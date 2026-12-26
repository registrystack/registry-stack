// SPDX-License-Identifier: Apache-2.0
//! The ordinary package/apply/service path against real PostgreSQL and OIDC.
#![cfg(feature = "postgres-test")]
#[path = "support/applied_settings.rs"]
mod applied_settings;
#[path = "support/failed_fixture.rs"]
mod failed_fixture;
#[cfg(target_os = "linux")]
#[path = "support/larger_replies_memory.rs"]
mod larger_replies_memory;
#[path = "support/permit_continuity.rs"]
mod permit_continuity;
#[path = "support/refused_snapshot.rs"]
mod refused_snapshot;
#[path = "support/upgrade_rehearsal.rs"]
mod upgrade_rehearsal;
use chrono::Utc;
use registry_coordinator::{
    adapters::HttpAdapters,
    deployment,
    http::{self, HttpState},
    project,
    reason::{CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    runtime::RuntimeConfig,
    store::AUDIT_SCHEMA,
};
use registry_platform_config::PackageConfig;
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use registry_platform_oidc::call_context::{
    CallContextSigner, ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
};
use registry_platform_testing::{TestAuthorizationServer, TestClient};
use serde_json::{json, Value};
use std::{fs, sync::Arc};
use uuid::Uuid;

fn attested_reason(code: CoordinatorReasonCode, reference: &str) -> CoordinatorReason {
    CoordinatorReason {
        reason_code: code,
        operator_reference: Some(
            OperatorReference::parse(reference).expect("valid synthetic operator reference"),
        ),
    }
}
fn private(path: &std::path::Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
// Execute the actual binary, with one process-owned ctl audit companion.
fn local_cli(path: &std::path::Path, command: &str, success: bool) -> Value {
    local_cli_args(path, &[command], success)
}
fn local_cli_args(path: &std::path::Path, args: &[&str], success: bool) -> Value {
    let command = args[0];
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "--runtime-config"])
        .arg(path)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        output.status.success(),
        success,
        "{command}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["kind"], "CoordinatorCtlReport");
    assert_eq!(report["ok"], success);
    assert!(report["diagnostics"].is_array());
    report
}
async fn serve_fixture(state: HttpState) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, http::router(state)).await.unwrap();
    });
    (origin, task)
}
async fn assert_status_audit(
    http: &reqwest::Client,
    origin: &str,
    credential: &str,
    run: &str,
    audit_path: &std::path::Path,
    expected_status: u16,
    expected_outcome: &str,
) {
    let before = fs::read_to_string(audit_path).unwrap().lines().count();
    let response = http
        .get(format!("{origin}/v1/runs/{run}"))
        .bearer_auth(credential)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), expected_status);
    assert_eq!(response.headers()["cache-control"], "no-store");
    if expected_status != 200 {
        assert_eq!(
            response.headers()["content-type"],
            "application/problem+json"
        );
    }
    let body: Value = response.json().await.unwrap();
    if expected_status == 200 {
        assert_eq!(body["runId"], run);
        assert_eq!(body["workflow"], "delayed-follow-up");
    } else {
        assert_eq!(body["code"], "run.not-visible");
        assert_eq!(
            body["type"],
            "https://id.registrystack.org/problems/registry-coordinator/run/not-visible"
        );
        assert_eq!(body["status"], 404);
        assert!(body["traceId"].as_str().is_some_and(|id| id.len() == 32));
        assert!(body.get("runId").is_none());
    }
    let entries = fs::read_to_string(audit_path)
        .unwrap()
        .lines()
        .skip(before)
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 2, "one status request has one audit pair");
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    for entry in &entries {
        assert_eq!(entry["record"]["action"], "status");
    }
    assert_eq!(entries[1]["record"]["outcome"], expected_outcome);
}
async fn assert_run_flow_refused(
    http: &reqwest::Client,
    origin: &str,
    credential: &str,
    run: &str,
    audit_path: &std::path::Path,
) {
    for (method, suffix) in [
        (reqwest::Method::GET, ""),
        (reqwest::Method::GET, "/inspect"),
        (reqwest::Method::GET, "/history"),
        (reqwest::Method::POST, "/retry-same"),
        (reqwest::Method::POST, "/cancel"),
        (reqwest::Method::POST, "/reconcile"),
        (reqwest::Method::POST, "/reconcile-reminder"),
        (reqwest::Method::POST, "/settle-reminder"),
        (reqwest::Method::POST, "/resolve-follow-up"),
    ] {
        let before = fs::read_to_string(audit_path).unwrap().lines().count();
        let mut request = http
            .request(method.clone(), format!("{origin}/v1/runs/{run}{suffix}"))
            .bearer_auth(credential);
        if method == reqwest::Method::POST {
            request =
                request.json(&json!({"reasonCode":"incident","operatorReference":"DENIED-FLOW-1"}));
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 404, "{method} {suffix}");
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(
            response.headers()["content-type"],
            "application/problem+json"
        );
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "run.not-visible");
        assert_eq!(body["status"], 404);
        assert!(body.get("runId").is_none());
        let rendered = body.to_string();
        assert!(!rendered.contains(run));
        assert!(!rendered.contains("delayed-follow-up"));

        let entries = fs::read_to_string(audit_path)
            .unwrap()
            .lines()
            .skip(before)
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 2, "{method} {suffix} has one audit pair");
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
        for entry in &entries {
            assert_eq!(entry["record"]["action"], "status");
        }
        assert_eq!(entries[1]["record"]["outcome"], "unknown");
    }
}
async fn assert_authenticated_run_validation(
    http: &reqwest::Client,
    origin: &str,
    database: &str,
    namespace: &str,
    operator: &str,
    producer: &str,
) {
    let routes = [
        ("GET", ""),
        ("GET", "/inspect"),
        ("GET", "/history"),
        ("POST", "/retry-same"),
        ("POST", "/cancel"),
        ("POST", "/reconcile"),
        ("POST", "/reconcile-reminder"),
        ("POST", "/settle-reminder"),
        ("POST", "/resolve-follow-up"),
    ];
    let absent = Uuid::new_v4().to_string();
    let long_id = "x".repeat(46);
    let (mut locker, connection) = tokio_postgres::connect(database, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let lock = locker.transaction().await.unwrap();
    lock.batch_execute(&format!(
        "LOCK TABLE {namespace}.runs IN ACCESS EXCLUSIVE MODE"
    ))
    .await
    .unwrap();
    // Authentication, action refusal and malformed identifiers must answer
    // while any attempted run lookup would be blocked by this table lock.
    let checks = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for (method, suffix) in routes {
            for id in ["not-a-uuid", &long_id, "%FF", &absent] {
                for credential in [None, Some("not.a.valid-token")] {
                    let mut request = http
                        .request(
                            method.parse().unwrap(),
                            format!("{origin}/v1/runs/{id}{suffix}"),
                        )
                        .header("content-type", "application/json")
                        .body("{");
                    if let Some(credential) = credential {
                        request = request.bearer_auth(credential);
                    }
                    let response = request.send().await.unwrap();
                    assert_eq!(
                        response.status(),
                        401,
                        "{method} {suffix} refuses credentials first"
                    );
                    assert_eq!(response.headers()["www-authenticate"], "Bearer");
                    assert_eq!(response.headers()["cache-control"], "no-store");
                    assert_eq!(
                        response.json::<Value>().await.unwrap()["code"],
                        "authentication.refused"
                    );
                }
            }
            for id in ["not-a-uuid", &long_id, "%FF"] {
                let response = http
                    .request(
                        method.parse().unwrap(),
                        format!("{origin}/v1/runs/{id}{suffix}"),
                    )
                    .bearer_auth(operator)
                    .header("content-type", "application/json")
                    .body("{")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), 400);
                assert!(response.headers().get("www-authenticate").is_none());
                let problem = response.json::<Value>().await.unwrap();
                assert_eq!(problem["code"], "request.invalid");
                assert!(!problem.to_string().contains(id));
            }
            if !suffix.is_empty() {
                let response = http
                    .request(
                        method.parse().unwrap(),
                        format!("{origin}/v1/runs/not-a-uuid{suffix}"),
                    )
                    .bearer_auth(producer)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), 403);
                assert!(response.headers().get("www-authenticate").is_none());
                assert_eq!(
                    response.json::<Value>().await.unwrap()["code"],
                    "operation.not-authorized"
                );
            }
        }
        for query in [
            "limit=not-an-integer",
            "limit=0",
            "limit=101",
            "unknown=1",
            "limit=1&limit=2",
        ] {
            let invalid = if matches!(query, "limit=0" | "limit=101") {
                "request.limit-out-of-range"
            } else {
                "request.invalid"
            };
            for (credential, expected, code) in [
                (None, 401, "authentication.refused"),
                (Some("not.a.valid-token"), 401, "authentication.refused"),
                (Some(operator), 400, invalid),
            ] {
                let mut request = http.get(format!("{origin}/v1/runs?{query}"));
                if let Some(credential) = credential {
                    request = request.bearer_auth(credential);
                }
                let response = request.send().await.unwrap();
                assert_eq!(response.status(), expected);
                assert_eq!(
                    response
                        .headers()
                        .get("www-authenticate")
                        .map(|value| value.to_str().unwrap()),
                    if expected == 401 {
                        Some("Bearer")
                    } else {
                        None
                    }
                );
                assert_eq!(response.json::<Value>().await.unwrap()["code"], code);
            }
        }
    })
    .await;
    lock.rollback().await.unwrap();
    assert!(
        checks.is_ok(),
        "authentication or malformed input attempted a run database read"
    );
    // The accepted UUID syntaxes still reach the authorized absence lookup.
    for id in [
        absent.clone(),
        absent.replace('-', ""),
        format!("{{{absent}}}"),
        format!("urn:uuid:{absent}"),
    ] {
        for (method, suffix) in routes {
            let response = http
                .request(
                    method.parse().unwrap(),
                    format!("{origin}/v1/runs/{id}{suffix}"),
                )
                .bearer_auth(operator)
                .header("content-type", "application/json")
                .body("{")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 404);
            assert!(response.headers().get("www-authenticate").is_none());
        }
    }
    // Transport body bounds remain before product parsing or authorization.
    let oversized = http
        .post(format!("{origin}/v1/runs/{absent}/cancel"))
        .body("x".repeat(131_073))
        .send()
        .await
        .unwrap();
    assert_eq!(oversized.status(), 413);
    assert_eq!(
        oversized.headers()["content-type"],
        "application/problem+json"
    );
    assert_eq!(
        oversized.json::<Value>().await.unwrap()["code"],
        "request.body-too-large"
    );
}
async fn fixture_job_state(
    admin: &tokio_postgres::Client,
    namespace: &str,
    run: Uuid,
    state: &str,
    uncertain: bool,
) {
    admin.execute(&format!("UPDATE {namespace}.jobs SET state=$2,uncertain=$3,attempt=GREATEST(attempt,1),next_attempt_at=CASE WHEN $2='pending' THEN clock_timestamp() ELSE NULL END,attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL,delivered_at=CASE WHEN $2='delivered' THEN clock_timestamp() ELSE NULL END,dead_lettered_at=CASE WHEN $2='dead-lettered' THEN clock_timestamp() ELSE NULL END,expired_at=CASE WHEN $2='expired' THEN clock_timestamp() ELSE NULL END,failure_code=NULL WHERE run_id=$1"), &[&run,&state,&uncertain]).await.unwrap();
}
struct ServiceProcess(std::process::Child);
impl std::ops::Deref for ServiceProcess {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for ServiceProcess {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for ServiceProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// Coordinator logs its configured port even when the kernel assigns one.
// Give each child a distinct port below the usual ephemeral range without
// briefly binding it here. Only the child's startup event confirms ownership.
fn next_service_port() -> u16 {
    static NEXT: std::sync::OnceLock<std::sync::atomic::AtomicU16> = std::sync::OnceLock::new();
    let next = NEXT.get_or_init(|| {
        let bytes = Uuid::new_v4().into_bytes();
        let offset = u16::from_le_bytes([bytes[0], bytes[1]]) % 9_000;
        std::sync::atomic::AtomicU16::new(20_000 + offset)
    });
    let port = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    assert!(
        port < 30_000,
        "the service fixture exhausted its port range"
    );
    port
}
fn spawn_service(path: &std::path::Path, recovery_only: bool) -> ServiceProcess {
    spawn_service_with(
        std::path::Path::new(env!("CARGO_BIN_EXE_coordinator")),
        path,
        recovery_only,
    )
}
fn spawn_service_with(
    bin: &std::path::Path,
    path: &std::path::Path,
    recovery_only: bool,
) -> ServiceProcess {
    let mut command = std::process::Command::new(bin);
    command.arg("--runtime-config").arg(path);
    if recovery_only {
        command.arg("--recovery-only");
    }
    ServiceProcess(
        command
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    )
}
async fn await_service_exit(child: &mut ServiceProcess) -> std::process::ExitStatus {
    await_service_exit_within(child, std::time::Duration::from_secs(10)).await
}
async fn await_service_exit_within(
    child: &mut ServiceProcess,
    limit: std::time::Duration,
) -> std::process::ExitStatus {
    tokio::time::timeout(limit, async {
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        child.kill().unwrap();
        child.wait().unwrap();
        panic!("bounded service fixture did not exit");
    })
}
async fn stop_service(child: &mut ServiceProcess) {
    assert!(std::process::Command::new("kill")
        .arg("-INT")
        .arg(child.id().to_string())
        .status()
        .unwrap()
        .success());
    assert!(await_service_exit(child).await.success());
}
async fn assert_bounded_readiness(
    http: &reqwest::Client,
    origin: &str,
    database: &str,
    namespace: &str,
) {
    let ready = http.get(format!("{origin}/ready")).send().await.unwrap();
    assert_eq!(ready.status(), 200);
    assert_eq!(
        ready.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!({"ready": true, "status": "ready", "posture": "production", "developmentSettings": []})
    );
    let (mut locker, connection) = tokio_postgres::connect(database, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let lock = locker.transaction().await.unwrap();
    lock.query_one(
        &format!("SELECT id FROM {namespace}.admission_lock WHERE id FOR UPDATE"),
        &[],
    )
    .await
    .unwrap();
    // Probes may read fresh control/custody state, but must neither rescan live
    // snapshots under the admission lock nor calculate doctor's run counts.
    lock.batch_execute(&format!(
        "LOCK TABLE {namespace}.runs IN ACCESS EXCLUSIVE MODE"
    ))
    .await
    .unwrap();
    let probes = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut pending = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let http = http.clone();
            let url = format!("{origin}/ready");
            pending.spawn(async move { http.get(url).send().await.unwrap().status() });
        }
        while let Some(result) = pending.join_next().await {
            assert_eq!(result.unwrap(), 200);
        }
    })
    .await;
    lock.rollback().await.unwrap();
    assert!(
        probes.is_ok(),
        "repeated readiness probes waited for live-work locks"
    );
    // A successful cached binding inspection never caches mutable recovery or
    // key-custody decisions. Each change must be visible on the next probe.
    for column in ["restore_hold", "admissions_hold"] {
        locker
            .batch_execute(&format!(
                "UPDATE {namespace}.control SET {column}=true WHERE id"
            ))
            .await
            .unwrap();
        assert_eq!(
            http.get(format!("{origin}/ready"))
                .send()
                .await
                .unwrap()
                .status(),
            503
        );
        locker
            .batch_execute(&format!(
                "UPDATE {namespace}.control SET {column}=false WHERE id"
            ))
            .await
            .unwrap();
        assert_eq!(
            http.get(format!("{origin}/ready"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let marker: String = locker
        .query_one(
            &format!("SELECT admission_key_commitment FROM {namespace}.control WHERE id"),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    locker
        .execute(
            &format!("UPDATE {namespace}.control SET admission_key_commitment=$1 WHERE id"),
            &[&"wrong-key"],
        )
        .await
        .unwrap();
    assert_eq!(
        http.get(format!("{origin}/ready"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    locker
        .execute(
            &format!("UPDATE {namespace}.control SET admission_key_commitment=$1 WHERE id"),
            &[&marker],
        )
        .await
        .unwrap();
    assert_eq!(
        http.get(format!("{origin}/ready"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}
async fn assert_reapply_preserves_schema_and_work(
    admin: &tokio_postgres::Client,
    namespace: &str,
    migration: &registry_coordinator::store::Store,
    runtime: &RuntimeConfig,
    workflows: &deployment::Workflows,
    store: &registry_coordinator::store::Store,
) {
    let rows_sql = format!(
        "SELECT jsonb_build_object(
            'runs',(SELECT jsonb_agg(to_jsonb(r) ORDER BY run_id) FROM {namespace}.runs r),
            'jobs',(SELECT jsonb_agg(to_jsonb(j) ORDER BY run_id,step) FROM {namespace}.jobs j),
            'ledger',(SELECT jsonb_agg(version ORDER BY version) FROM {namespace}.coordinator_migrations),
            'schemaVersion',(SELECT schema_version FROM {namespace}.control WHERE id))"
    );
    // Grants rewrite ACLs on every apply; relations, columns and constraints
    // are created once and never replaced.
    let catalog_sql = "SELECT jsonb_agg(entry ORDER BY entry) FROM (
            SELECT format('relation %s %s %s', c.relname, c.oid, c.relfilenode) AS entry
              FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1
            UNION ALL
            SELECT format('column %s.%s %s %s', t.relname, a.attname, a.attnum, a.atttypid)
              FROM pg_attribute a JOIN pg_class t ON t.oid=a.attrelid
              JOIN pg_namespace n ON n.oid=t.relnamespace
              WHERE n.nspname=$1 AND a.attnum>0 AND NOT a.attisdropped
            UNION ALL
            SELECT format('constraint %s.%s %s %s %s', t.relname, k.conname, k.oid, k.xmin, pg_get_constraintdef(k.oid))
              FROM pg_constraint k JOIN pg_class t ON t.oid=k.conrelid
              JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname=$1) entries";
    let before: Value = admin.query_one(&rows_sql, &[]).await.unwrap().get(0);
    let catalog: Value = admin
        .query_one(catalog_sql, &[&namespace])
        .await
        .unwrap()
        .get(0);
    assert!(!before["runs"].as_array().unwrap().is_empty());
    assert!(!before["jobs"].as_array().unwrap().is_empty());
    assert_eq!(before["ledger"], json!([13]));
    assert_eq!(before["schemaVersion"], 13);
    for _ in 0..2 {
        deployment::apply(migration, runtime, workflows, &[], None)
            .await
            .unwrap();
        deployment::check(store, runtime, workflows.digest())
            .await
            .unwrap();
        let after: Value = admin.query_one(&rows_sql, &[]).await.unwrap().get(0);
        assert_eq!(after, before, "apply must preserve protected work");
        let after: Value = admin
            .query_one(catalog_sql, &[&namespace])
            .await
            .unwrap()
            .get(0);
        assert_eq!(after, catalog, "apply must not change the created schema");
    }
}
// Listener polling is cheap, but readiness performs the complete database and
// audit checks. Its deadline is the overall budget, not a 200ms health-probe
// assumption. Retain only fixed transport categories and numeric statuses.
async fn probe_service_readiness(
    http: &reqwest::Client,
    origin: &str,
    budget: std::time::Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + budget;
    let mut stage = "listener";
    let mut last_status = None;
    let mut last_failure = "none";
    let result = tokio::time::timeout_at(deadline, async {
        loop {
            let mut request = http.get(format!(
                "{origin}/{}",
                if stage == "readiness" {
                    "ready"
                } else {
                    "health"
                }
            ));
            if stage != "readiness" {
                request = request.timeout(std::time::Duration::from_millis(200));
            }
            match request.send().await {
                Ok(response) => {
                    last_status = Some(response.status().as_u16());
                    last_failure = "none";
                    if response.status() == 200 {
                        if stage == "readiness" {
                            return;
                        }
                        stage = "readiness";
                        last_status = None;
                        continue;
                    }
                }
                Err(error) => {
                    last_failure = if error.is_timeout() {
                        "timeout"
                    } else if error.is_connect() {
                        "connect"
                    } else {
                        "transport"
                    };
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    result.map_err(|_| format!("stage={stage}, last_status={last_status:?}, last_transport_failure={last_failure}, overall_budget_elapsed=true"))
}

#[tokio::test]
async fn readiness_probe_uses_overall_budget_for_database_evaluation() {
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };
    let service = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&service)
        .await;
    Mock::given(method("GET"))
        .and(path("/ready"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_millis(300)))
        .expect(1)
        .mount(&service)
        .await;
    probe_service_readiness(
        &registry_platform_httputil::reqwest_client(),
        &service.uri(),
        std::time::Duration::from_secs(2),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn readiness_probe_never_accepts_health_or_unready_as_ready() {
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };
    let service = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&service)
        .await;
    Mock::given(method("GET"))
        .and(path("/ready"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&service)
        .await;
    let error = probe_service_readiness(
        &registry_platform_httputil::reqwest_client(),
        &service.uri(),
        std::time::Duration::from_millis(300),
    )
    .await
    .unwrap_err();
    assert!(error.contains("stage=readiness"));
    assert!(error.contains("last_status=Some(503)"));
    assert!(error.contains("overall_budget_elapsed=true"));
}

#[tokio::test]
async fn split_activation_and_real_router_enforce_owned_progress_and_operator_recovery() {
    let database = std::env::var("COORDINATOR_TEST_DATABASE_URL")
        .expect("COORDINATOR_TEST_DATABASE_URL names a disposable PostgreSQL 17+ database");
    let (admin, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let project_path = root_path.join("project");
    project::init(&project_path, Some("delayed-follow-up")).unwrap();
    let package_path = root_path.join("package");
    let digest = deployment::package(&project_path, &package_path).unwrap();
    let suffix = Uuid::new_v4().simple().to_string();
    let role = format!("coord_{suffix}");
    let namespace = format!("coordinator_{suffix}");
    let password = Uuid::new_v4().simple().to_string();
    admin.batch_execute(&format!("CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS")).await.unwrap();
    let mut runtime_url =
        url::Url::parse(&database).expect("test DB URL is a local PostgreSQL URL");
    runtime_url.set_username(&role).unwrap();
    runtime_url.set_password(Some(&password)).unwrap();
    private(
        &root_path.join("runtime-url"),
        runtime_url.as_str().as_bytes(),
    );
    private(&root_path.join("migration-url"), database.as_bytes());
    // Binary key custody accepts every byte value, including NUL.
    for (name, byte) in [("state-key", 71), ("admission-key", 72), ("audit-key", 73)] {
        let mut key = [byte; 32];
        key[7] = 0;
        private(&root_path.join(name), &key);
    }
    let issuer = TestAuthorizationServer::builder()
        .with_signing_key(generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap())
        .client(TestClient::new("producer"))
        .client(TestClient::new("operator"))
        .start()
        .await;
    private(
        &root_path.join("reader-jwk"),
        registry_platform_testing::fixtures::ED25519_PRIVATE_JWK.as_bytes(),
    );
    private(
        &root_path.join("notices-jwk"),
        registry_platform_testing::fixtures::ED25519_PRIVATE_JWK.as_bytes(),
    );
    let path = root_path.join("runtime.yaml");
    let template = include_str!("../../../products/coordinator/examples/single-flow-runtime.yaml");
    let mut doc: Value = yaml_value(
        template,
        registry_coordinator::runtime::API_VERSION,
        registry_coordinator::runtime::KIND,
    )
    .unwrap();
    doc["namespace"] = json!(namespace);
    doc["secretProviders"]["file"]["root"] = json!(&root_path);
    doc["database"]["runtimeUrlRef"] = json!("secret:file/runtime-url");
    doc["database"]["migrationUrlRef"] = json!("secret:file/migration-url");
    doc["database"]
        .as_object_mut()
        .unwrap()
        .remove("caBundleRef");
    doc["database"]["transport"] = json!("loopback-plaintext");
    let d = &mut doc["deployment"];
    d.as_object_mut().unwrap().remove("packages");
    d["databaseId"] = json!("router-test");
    d["runtimeRole"] = json!(role);
    d["operatorProfiles"] = json!(["operator"]);
    d["recoveryProfiles"] = json!(["operator"]);
    d["workflows"] = json!({
        "delayed-follow-up": {
            "package": {"root": package_path, "expectedDigest": digest},
            "startingProfiles": ["producer"],
            "operatorProfiles": ["operator"],
            "recoveryProfiles": ["operator"],
        }
    });
    d["listener"] = json!({"bind":"127.0.0.1:0","tlsTermination":"loopback-plaintext"});
    d["auditFile"] = json!(root_path.join("audit.jsonl"));
    d["stateKeys"] = json!({"1":{"keyRef":"secret:file/state-key"}});
    d["admissionKeyRef"] = json!("secret:file/admission-key");
    d["auditKeyRef"] = json!("secret:file/audit-key");
    d["authentication"] = json!({"issuers":{"main":{"issuer":issuer.issuer(),"audience":"urn:coordinator:test","scopeClaim":"scope","jwksSource":{"type":"uri","uri":issuer.jwks_uri()},"allowedClients":"from-access-profiles"}},"accessProfiles":{"producer":{"actsAs":"requester","requesterClients":["producer"],"subjects":["owner-a","owner-b","audit-owner"],"requiredScopes":["coordinator:start"]},"operator":{"actsAs":"operator","requesterClients":["operator"],"subjects":["operator-1"],"requiredScopes":["coordinator:operate"]}}});
    fs::write(&path, serde_norway::to_string(&doc).unwrap()).unwrap();
    let runtime = Arc::new(RuntimeConfig::load(&path).unwrap());
    let workflows =
        Arc::new(deployment::load_workflows(deployment::config(&runtime).unwrap()).unwrap());
    let package = workflows.get("delayed-follow-up").unwrap().clone();
    let workflow_revision = package.definition.digest.clone();
    let workflows_digest = workflows.digest().to_owned();
    assert_ne!(
        workflows_digest, digest,
        "the set digest names the workflows, not one package"
    );
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    let applied = deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    assert_eq!(applied.workflows_digest, workflows_digest);
    assert_eq!(applied.activation.package_digest, workflows_digest);
    assert_eq!(
        changes(&applied),
        pairs(&[("delayed-follow-up", "install")])
    );
    let apply_audit = fs::read_to_string(migration.audit_writer().path().unwrap()).unwrap();
    let apply_entries = apply_audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(apply_entries.len(), 2);
    assert_eq!(apply_entries[0]["record"]["action"], "activation.apply");
    assert_eq!(apply_entries[0]["phase"], "request");
    assert_eq!(apply_entries[1]["phase"], "response");
    assert_eq!(
        apply_entries[0]["correlation"],
        apply_entries[1]["correlation"]
    );
    for entry in apply_entries {
        assert_eq!(entry["schema"], AUDIT_SCHEMA);
        assert_eq!(entry["posture"], "production");
    }
    drop(migration);
    for (activation_file, recorded, opposite) in [
        (path.clone(), "production", "development"),
        (
            root_path.join("development-runtime.yaml"),
            "development",
            "production",
        ),
    ] {
        let development_namespace = format!("{namespace}_dev");
        if recorded == "development" {
            let mut development_doc = doc.clone();
            development_doc["namespace"] = json!(&development_namespace);
            development_doc["deployment"]["auditFile"] =
                json!(root_path.join("development-audit.jsonl"));
            fs::write(
                &activation_file,
                serde_norway::to_string(&development_doc).unwrap(),
            )
            .unwrap();
            let applied = local_cli_args(&activation_file, &["apply", "--posture", recorded], true);
            assert_eq!(applied["activation"]["posture"], recorded);
            let declared = registry_platform_config::declared_from(Some(recorded), None).unwrap();
            let config = RuntimeConfig::load_with_posture(&activation_file, declared).unwrap();
            let audit_store = deployment::open_ctl(&config, true).await.unwrap();
            let audit_file = audit_store.audit_writer().path().unwrap().to_owned();
            drop(audit_store);
            let journal = fs::read_to_string(audit_file).unwrap();
            assert!(!journal.is_empty());
            for line in journal.lines() {
                let line: Value = serde_json::from_str(line).unwrap();
                assert_eq!(line["posture"], "development");
            }
        }
        for verb in ["plan", "apply", "deployment-status"] {
            let status = verb == "deployment-status";
            let report = local_cli_args(&activation_file, &[verb, "--posture", opposite], status);
            assert_eq!(
                report["diagnostics"][0]["code"], "platform.activation.posture-mismatch",
                "{report}"
            );
            if status {
                assert_eq!(report["active"]["posture"], recorded);
                assert_eq!(report["diagnostics"][0]["path"], "/database/runtimeUrlRef");
            }
        }
        let declared = registry_platform_config::declared_from(Some(opposite), None).unwrap();
        let config = RuntimeConfig::load_with_posture(&activation_file, declared).unwrap();
        let store = deployment::open(&config, false).await.unwrap();
        let error = deployment::check(&store, &config, &workflows_digest)
            .await
            .unwrap_err();
        assert_eq!(error.code, "platform.activation.posture-mismatch");
        drop(store);
        if recorded == "development" {
            admin
                .batch_execute(&format!("DROP SCHEMA {development_namespace} CASCADE"))
                .await
                .unwrap();
        }
    }
    // deployment::open locks the audit file before checking transport.
    // Give each probe its own file because a parallel test's child can
    // hold the inherited lock until exec, even after a failed open.
    let transport_probe = |file: &str| {
        let mut config = runtime.as_ref().clone();
        config.deployment.as_mut().unwrap().audit_path = root_path.join(file);
        config
    };
    let mut missing_tls = transport_probe("missing-tls.jsonl");
    missing_tls.database.transport = None;
    let error = deployment::open(&missing_tls, false)
        .await
        .err()
        .expect("TLS is required");
    assert_eq!(error.code, "database-tls-required");
    assert_eq!(error.field.as_deref(), Some("database.runtimeUrlRef"));
    assert_eq!(error.suggested_action.as_deref(), Some("Add sslmode=verify-full for a TLS database, or set database.transport: loopback-plaintext for PostgreSQL on this host."));

    let mut remote_url = runtime_url.clone();
    remote_url.set_host(Some("10.0.0.5")).unwrap();
    private(
        &root_path.join("runtime-url"),
        remote_url.as_str().as_bytes(),
    );
    let remote_host = transport_probe("remote-host.jsonl");
    let error = deployment::open(&remote_host, false)
        .await
        .err()
        .expect("loopback transport refuses remote hosts");
    assert_eq!(error.code, "platform.database.transport-host-mismatch");
    assert_eq!(error.field.as_deref(), Some("database.transport"));
    private(
        &root_path.join("runtime-url"),
        runtime_url.as_str().as_bytes(),
    );
    let store = deployment::open(&runtime, false).await.unwrap();
    deployment::check(&store, &runtime, &workflows_digest)
        .await
        .unwrap();
    let mut wrong_identity = (*runtime).clone();
    wrong_identity.deployment.as_mut().unwrap().database_id = "wrong-database".into();
    assert!(
        deployment::check(&store, &wrong_identity, &workflows_digest)
            .await
            .is_err()
    );
    // Status validates with runtime credentials only; even an absent migration
    // credential must not affect it. Plan remains a non-validating observation.
    let status_path = root_path.join("status-runtime.yaml");
    let mut status_doc = doc.clone();
    status_doc["database"]["migrationUrlRef"] = json!("secret:file/absent-migration-url");
    fs::write(&status_path, serde_norway::to_string(&status_doc).unwrap()).unwrap();
    let active_before: Value = admin
        .query_one(
            &format!("SELECT to_jsonb(c) FROM {namespace}.control c"),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let activation_count: i64 = admin
        .query_one(
            &format!("SELECT count(*) FROM {namespace}.coordinator_activations"),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let planned = local_cli(&status_path, "plan", true);
    assert_eq!(planned["workflowsDigest"], workflows_digest);
    assert_eq!(planned["workflows"][0]["change"], "unchanged");
    assert_eq!(planned["workflows"][0]["packageDigest"], digest);
    assert_eq!(planned["appliesUnattended"], true, "{planned:#}");
    // Plan does not queue behind a transaction that holds the admission lock:
    // it gives up after a short wait and names the deployment unverified.
    let (mut locker, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
        .await
        .unwrap();
    let locker_connection = tokio::spawn(async move {
        let _ = connection.await;
    });
    let lock = locker.transaction().await.unwrap();
    lock.query_one(
        &format!("SELECT id FROM {namespace}.admission_lock WHERE id FOR UPDATE"),
        &[],
    )
    .await
    .unwrap();
    let started = std::time::Instant::now();
    let blocked = local_cli(&status_path, "plan", true);
    assert!(started.elapsed() < std::time::Duration::from_secs(30));
    assert_eq!(blocked["appliesUnattended"], false, "{blocked:#}");
    assert_eq!(
        blocked["unattendedReasons"][0]["code"],
        "coordinator.unattended.deployment-unverified"
    );
    lock.rollback().await.unwrap();
    drop(locker);
    locker_connection.await.unwrap();
    assert_eq!(
        local_cli(&status_path, "plan", true)["appliesUnattended"],
        true
    );
    status_doc["deployment"]["databaseId"] = json!("wrong-database");
    fs::write(&status_path, serde_norway::to_string(&status_doc).unwrap()).unwrap();
    let wrong = local_cli(&status_path, "plan", true);
    assert_eq!(wrong["databaseId"], "wrong-database");
    assert_eq!(wrong["appliesUnattended"], false);
    assert_eq!(
        wrong["unattendedReasons"][0]["code"],
        "coordinator.unattended.deployment-unverified"
    );
    assert_eq!(
        local_cli(&status_path, "deployment-status", false)["diagnostics"][0]["code"],
        "coordinator.deployment.refused"
    );
    status_doc["deployment"]["databaseId"] = json!("router-test");
    fs::write(&status_path, serde_norway::to_string(&status_doc).unwrap()).unwrap();
    let checked = local_cli(&status_path, "deployment-status", true);
    assert_eq!(checked["status"], "complete");
    assert_eq!(checked["outcome"], "checked");
    assert_eq!(checked["databaseId"], "router-test");
    assert_eq!(checked["workflowsDigest"], workflows_digest);
    assert_eq!(checked["workflows"], json!({"delayed-follow-up": digest}));
    assert_eq!(checked["schemaVersion"], 13);
    assert_eq!(checked["runtimeRole"], role);
    assert_eq!(checked["active"]["roleMode"], "split");
    status_doc["deployment"]["runtimeRole"] = json!("wrong_runtime_role");
    fs::write(&status_path, serde_norway::to_string(&status_doc).unwrap()).unwrap();
    let other_role = local_cli(&status_path, "plan", true);
    assert_eq!(other_role["runtimeRole"], "wrong_runtime_role");
    assert_eq!(other_role["appliesUnattended"], false);
    assert!(other_role["unattendedReasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |reason| reason["code"] == "coordinator.unattended.runtime-role-change"
                && reason["path"] == "runtimeRole"
        ));
    let wrong_role = local_cli(&status_path, "deployment-status", false);
    assert_eq!(
        wrong_role["diagnostics"][0]["code"],
        "coordinator.deployment.refused"
    );
    assert!(wrong_role["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("runtimeRole"));
    status_doc["deployment"]["runtimeRole"] = json!(role);
    fs::write(&status_path, serde_norway::to_string(&status_doc).unwrap()).unwrap();
    local_cli(&status_path, "deployment-status", true);
    // The trusted migration owner simulates inconsistent activation metadata.
    // Status must validate this name separately from the configured role.
    admin.batch_execute(&format!("UPDATE {namespace}.coordinator_activations SET runtime_role='wrong_activation_role' WHERE apply_order=(SELECT max(apply_order) FROM {namespace}.coordinator_activations)")).await.unwrap();
    assert_eq!(
        local_cli(&status_path, "plan", true)["active"]["runtimeRole"],
        "wrong_activation_role"
    );
    assert_eq!(
        local_cli(&status_path, "deployment-status", false)["diagnostics"][0]["code"],
        "coordinator.deployment.refused"
    );
    admin.batch_execute(&format!("UPDATE {namespace}.coordinator_activations SET runtime_role='{role}' WHERE apply_order=(SELECT max(apply_order) FROM {namespace}.coordinator_activations)")).await.unwrap();
    local_cli(&status_path, "deployment-status", true);
    // Plan answers that it applies unattended only when the deployment check
    // `deployment-status` and serving run accepts the deployment. Each state
    // below keeps every workflow unchanged, the schema current and the
    // runtime role recorded, and that check refuses it.
    let connected_role = format!("coord_connected_{suffix}");
    admin.batch_execute(&format!("CREATE ROLE {connected_role} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOBYPASSRLS; GRANT {role} TO {connected_role}")).await.unwrap();
    let mut connected_url = runtime_url.clone();
    connected_url.set_username(&connected_role).unwrap();
    private(
        &root_path.join("connected-runtime-url"),
        connected_url.as_str().as_bytes(),
    );
    let latest_activation =
        format!("apply_order=(SELECT max(apply_order) FROM {namespace}.coordinator_activations)");
    let mut observed = Vec::new();
    for (drift, runtime_url_ref, setup, revert, reason, refusal) in [
        (
            "runtime URL connects as another role than runtimeRole",
            "secret:file/connected-runtime-url",
            String::new(),
            String::new(),
            "coordinator.unattended.deployment-unverified",
            "runtimeRole",
        ),
        (
            "runtime role may update an immutable control column",
            "secret:file/runtime-url",
            format!("GRANT UPDATE(active_flows) ON {namespace}.control TO {role}"),
            format!("REVOKE UPDATE(active_flows) ON {namespace}.control FROM {role}"),
            "coordinator.unattended.runtime-role-change",
            "immutable control write authority",
        ),
    ] {
        status_doc["database"]["runtimeUrlRef"] = json!(runtime_url_ref);
        fs::write(&status_path, serde_norway::to_string(&status_doc).unwrap()).unwrap();
        if !setup.is_empty() {
            admin.batch_execute(&setup).await.unwrap();
        }
        let planned = local_cli(&status_path, "plan", true);
        assert!(
            planned["workflows"]
                .as_array()
                .unwrap()
                .iter()
                .all(|workflow| workflow["change"] == "unchanged"),
            "{drift}: {planned:#}"
        );
        assert_eq!(planned["schema"]["pending"], json!([]), "{drift}");
        let reasons = planned["unattendedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|reason| reason["code"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        let status = local_cli(&status_path, "deployment-status", false);
        observed.push((
            drift,
            planned["appliesUnattended"].clone(),
            reasons.iter().any(|code| code == reason),
            status["diagnostics"][0]["code"].clone(),
            status["diagnostics"][0]["suggestedAction"]
                .as_str()
                .unwrap()
                .contains(refusal),
        ));
        if !revert.is_empty() {
            admin.batch_execute(&revert).await.unwrap();
        }
        status_doc["database"]["runtimeUrlRef"] = json!("secret:file/runtime-url");
        fs::write(&status_path, serde_norway::to_string(&status_doc).unwrap()).unwrap();
        local_cli(&status_path, "deployment-status", true);
    }
    admin
        .batch_execute(&format!("DROP ROLE {connected_role}"))
        .await
        .unwrap();
    assert_eq!(
        observed,
        observed
            .iter()
            .map(|(drift, ..)| (
                *drift,
                json!(false),
                true,
                json!("coordinator.deployment.refused"),
                true,
            ))
            .collect::<Vec<_>>(),
        "plan must not apply unattended a deployment that deployment-status refuses"
    );
    assert_eq!(
        local_cli(&status_path, "plan", true)["appliesUnattended"],
        true
    );
    // Key custody that differs from what apply registered is refused by name,
    // with its fix, and never with a key or its commitment.
    let mut next_key = [74; 32];
    next_key[7] = 0;
    private(&root_path.join("state-key-2"), &next_key);
    let registered: (String, Value) = admin
        .query_one(
            &format!(
                "SELECT admission_key_commitment,state_key_commitments FROM {namespace}.control"
            ),
            &[],
        )
        .await
        .map(|row| (row.get(0), row.get(1)))
        .unwrap();
    for (active, keys, fix) in [
        (
            2,
            json!({"1":{"keyRef":"secret:file/state-key"},"2":{"keyRef":"secret:file/state-key-2"}}),
            "coordinatorctl apply",
        ),
        (
            1,
            json!({"1":{"keyRef":"secret:file/state-key-2"}}),
            "deployment.stateKeys",
        ),
    ] {
        status_doc["deployment"]["activeStateKey"] = json!(active);
        status_doc["deployment"]["stateKeys"] = keys;
        fs::write(&status_path, serde_norway::to_string(&status_doc).unwrap()).unwrap();
        let refused = local_cli(&status_path, "deployment-status", false);
        let diagnostic = &refused["diagnostics"][0];
        assert_eq!(diagnostic["code"], "coordinator.command.state-key-custody");
        assert!(
            diagnostic["suggestedAction"]
                .as_str()
                .unwrap()
                .contains(fix),
            "{diagnostic}"
        );
        let printed = refused.to_string();
        assert!(!printed.contains(&registered.0));
        for commitment in registered.1.as_object().unwrap().values() {
            assert!(!printed.contains(commitment.as_str().unwrap()));
        }
    }
    status_doc["deployment"]["activeStateKey"] = json!(1);
    status_doc["deployment"]["stateKeys"] = json!({"1":{"keyRef":"secret:file/state-key"}});
    fs::write(&status_path, serde_norway::to_string(&status_doc).unwrap()).unwrap();
    local_cli(&status_path, "deployment-status", true);
    let other_project = root_path.join("other-project");
    project::init(&other_project, Some("delayed-follow-up")).unwrap();
    let functions = other_project.join("functions.rhai");
    fs::write(
        &functions,
        format!(
            "{}\n// A different checked package.\n",
            fs::read_to_string(&functions).unwrap()
        ),
    )
    .unwrap();
    let other_package = root_path.join("other-package");
    let other_digest = deployment::package(&other_project, &other_package).unwrap();
    assert_ne!(other_digest, digest);
    status_doc["deployment"]["workflows"]["delayed-follow-up"]["package"] =
        json!({"root":other_package,"expectedDigest":other_digest});
    fs::write(&status_path, serde_norway::to_string(&status_doc).unwrap()).unwrap();
    let planned = local_cli(&status_path, "plan", true);
    assert_eq!(planned["workflows"][0]["change"], "replace");
    assert_eq!(planned["workflows"][0]["packageDigest"], other_digest);
    assert_eq!(planned["workflows"][0]["activePackageDigest"], digest);
    assert_eq!(
        local_cli(&status_path, "deployment-status", false)["diagnostics"][0]["code"],
        "coordinator.deployment.refused"
    );
    status_doc["deployment"]["workflows"] = doc["deployment"]["workflows"].clone();
    fs::write(&status_path, serde_norway::to_string(&status_doc).unwrap()).unwrap();
    // Plan and apply cannot repair an incomplete installation. Recovery-only
    // startup uses the shorter deployment check and must refuse it too.
    for (damage, repair, advice) in [
        (
            format!("ALTER TABLE {namespace}.control DROP CONSTRAINT control_schema_version_check;
                     UPDATE {namespace}.control SET schema_version=11"),
            format!("UPDATE {namespace}.control SET schema_version=13;
                     ALTER TABLE {namespace}.control ADD CONSTRAINT control_schema_version_check CHECK(schema_version=13)"),
            "restore the complete backup",
        ),
        (
            format!("INSERT INTO {namespace}.coordinator_migrations VALUES(14)"),
            format!("DELETE FROM {namespace}.coordinator_migrations WHERE version=14"),
            "restore the complete backup",
        ),
        (
            format!("UPDATE {namespace}.coordinator_activations SET package_digest='sha256:{}' WHERE {latest_activation}", "0".repeat(64)),
            format!("UPDATE {namespace}.coordinator_activations SET package_digest='{workflows_digest}' WHERE {latest_activation}"),
            "correct database identity and packages",
        ),
        (
            format!("ALTER TABLE {namespace}.coordinator_activations RENAME COLUMN posture TO hidden_posture"),
            format!("ALTER TABLE {namespace}.coordinator_activations RENAME COLUMN hidden_posture TO posture"),
            "activation",
        ),
    ] {
        admin.batch_execute(&damage).await.unwrap();
        for command in ["plan", "apply", "deployment-status"] {
            // Only apply needs the migration role. The status fixture
            // deliberately has no migration credentials.
            let config = if command == "apply" { &path } else { &status_path };
            let refused = local_cli(config, command, false);
            assert_eq!(
                refused["diagnostics"][0]["code"],
                "coordinator.deployment.refused",
                "{command}: {advice}"
            );
            assert!(refused["diagnostics"][0]["suggestedAction"]
                .as_str()
                .unwrap()
                .contains(advice), "{command}: {advice}");
        }
        assert!(deployment::check(&store, &runtime, &workflows_digest).await.is_err());
        admin.batch_execute(&repair).await.unwrap();
        local_cli(&status_path, "deployment-status", true);
    }
    // With an intact layout, plan still reports grant drift.
    for (damage, repair) in [
        (
            format!("REVOKE SELECT ON {namespace}.jobs FROM {role}"),
            format!("GRANT SELECT ON {namespace}.jobs TO {role}"),
        ),
        (
            format!("GRANT UPDATE(activation_digest) ON {namespace}.control TO {role}"),
            format!("REVOKE UPDATE(activation_digest) ON {namespace}.control FROM {role}"),
        ),
        (
            format!("GRANT UPDATE(database_id) ON {namespace}.control TO {role}"),
            format!("REVOKE UPDATE(database_id) ON {namespace}.control FROM {role}"),
        ),
    ] {
        admin.batch_execute(&damage).await.unwrap();
        local_cli(&status_path, "plan", true);
        assert_eq!(
            local_cli(&status_path, "deployment-status", false)["diagnostics"][0]["code"],
            "coordinator.deployment.refused"
        );
        admin.batch_execute(&repair).await.unwrap();
        local_cli(&status_path, "deployment-status", true);
    }
    assert_eq!(
        admin
            .query_one(
                &format!("SELECT to_jsonb(c) FROM {namespace}.control c"),
                &[]
            )
            .await
            .unwrap()
            .get::<_, Value>(0),
        active_before
    );
    assert_eq!(
        admin
            .query_one(
                &format!("SELECT count(*) FROM {namespace}.coordinator_activations"),
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        activation_count
    );
    let runtime_connection = tokio_postgres::connect(runtime_url.as_str(), tokio_postgres::NoTls)
        .await
        .unwrap();
    let runtime_client = runtime_connection.0;
    tokio::spawn(async move {
        let _ = runtime_connection.1.await;
    });
    assert!(runtime_client
        .batch_execute(&format!("DELETE FROM {namespace}.coordinator_activations"))
        .await
        .is_err());
    assert!(runtime_client
        .batch_execute(&format!("CREATE TABLE {namespace}.forbidden(id int)"))
        .await
        .is_err());
    assert!(runtime_client
        .batch_execute(&format!(
            "UPDATE {namespace}.control SET active_flows_digest='forged' WHERE id"
        ))
        .await
        .is_err());
    assert!(runtime_client
        .batch_execute(&format!(
            "UPDATE {namespace}.control SET active_flows='{{}}' WHERE id"
        ))
        .await
        .is_err());
    assert!(runtime_client
        .batch_execute(&format!(
            "UPDATE {namespace}.control SET admission_key_commitment='forged' WHERE id"
        ))
        .await
        .is_err());
    let d = deployment::config(&runtime).unwrap();
    let authenticator = Arc::new(
        d.authenticator(&runtime.secret_providers, runtime.development.as_ref())
            .await
            .unwrap(),
    );
    let adapters = Arc::new(HttpAdapters::new(&runtime).unwrap());
    let recovery_authenticator = authenticator.clone();
    let recovery_adapters = adapters.clone();
    let recovery_store = store.clone();
    let recovery_runtime = runtime.clone();
    let recovery_package = package.clone();
    let recovery_flows = workflows.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            http::router(HttpState {
                recovery_only: false,
                store,
                runtime,
                workflows,
                authenticator,
                adapters,
            }),
        )
        .await
        .unwrap();
    });
    let http = registry_platform_httputil::reqwest_client();
    let token = |client, subject, scope| {
        issuer.issue_access_token(
            client,
            subject,
            "urn:coordinator:test",
            scope,
            Utc::now().timestamp() + 300,
        )
    };
    let a = token("producer", "owner-a", "coordinator:start");
    let b = token("producer", "owner-b", "coordinator:start");
    let op = token("operator", "operator-1", "coordinator:operate");
    let contract: Value = http
        .get(format!("{origin}/v1/workflows/delayed-follow-up"))
        .bearer_auth(&a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(contract["workflow"], "delayed-follow-up");
    assert_eq!(contract["workflowRevision"], workflow_revision);
    assert_eq!(
        contract["input"],
        recovery_package.definition.workflow.input
    );
    assert_eq!(
        contract["outcomes"],
        serde_json::to_value(&recovery_package.definition.workflow.outcomes).unwrap()
    );
    for (workflow, credential, expected) in
        [("delayed-follow-up", &op, 403), ("not-permitted", &a, 403)]
    {
        let response = http
            .get(format!("{origin}/v1/workflows/{workflow}"))
            .bearer_auth(credential)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "operation.not-authorized"
        );
    }

    let authorization_a = format!("Bearer {a}");
    let authorization_b = format!("Bearer {b}");
    let authorization_op = format!("Bearer {op}");
    for values in [
        [&authorization_a, &authorization_a],
        [&authorization_a, &authorization_b],
        [&authorization_b, &authorization_a],
        [&authorization_a, &authorization_op],
    ] {
        for (method, path) in [
            ("GET", "/v1/workflows/delayed-follow-up"),
            ("GET", "/v1/runs"),
            ("POST", "/v1/runs"),
            ("GET", "/v1/runs/00000000-0000-4000-8000-000000000001"),
            (
                "POST",
                "/v1/runs/00000000-0000-4000-8000-000000000001/retry-same",
            ),
        ] {
            let response = http
                .request(method.parse().unwrap(), format!("{origin}{path}"))
                .header("Authorization", values[0])
                .header("Authorization", values[1])
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 401, "{method} {path}");
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert_eq!(response.headers()["www-authenticate"], "Bearer");
            assert_eq!(
                response.json::<Value>().await.unwrap()["code"],
                "authentication.refused"
            );
        }
    }
    assert_authenticated_run_validation(&http, &origin, &database, &namespace, &op, &a).await;
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()});
    assert_bounded_readiness(&http, &origin, &database, &namespace).await;
    let long_key = "x".repeat(257);
    for keys in [
        vec![],
        vec![""],
        vec![long_key.as_str()],
        vec!["same-key", "same-key"],
        vec!["first-key", "second-key"],
        vec!["second-key", "first-key"],
    ] {
        for (credential, expected, code) in [
            (None, 401, "authentication.refused"),
            (Some(&op), 403, "operation.not-authorized"),
            (Some(&a), 400, "idempotency.key-invalid"),
        ] {
            let mut request = http
                .post(format!("{origin}/v1/runs"))
                .json(&json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":input}));
            for key in &keys {
                request = request.header("Idempotency-Key", *key);
            }
            if let Some(credential) = credential {
                request = request.bearer_auth(credential);
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), expected);
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert_eq!(response.json::<Value>().await.unwrap()["code"], code);
        }
    }
    let refused_counts = admin
        .query_one(
            &format!("SELECT (SELECT count(*) FROM {namespace}.runs), (SELECT count(*) FROM {namespace}.jobs)"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        (
            refused_counts.get::<_, i64>(0),
            refused_counts.get::<_, i64>(1)
        ),
        (0, 0),
        "malformed idempotency keys create no admission or dispatch job"
    );
    // A different config is initially compatible with an empty deployment.
    // Another old-config instance may admit work after this startup check.
    let mut drift = (*recovery_runtime).clone();
    let registry_coordinator::runtime::ConnectionConfig::Breg(bound_config) =
        drift.connections.get_mut("applications").unwrap()
    else {
        panic!("BReg binding")
    };
    bound_config.base_url = "http://127.0.0.1:48888".parse().unwrap();
    deployment::check_serving(&recovery_store, &drift, recovery_flows.digest())
        .await
        .unwrap();
    for (key, invalid) in [
        ("schema-invalid", json!({})),
        (
            "size-invalid",
            json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":"x".repeat(16_385)}),
        ),
    ] {
        let refused = http
            .post(format!("{origin}/v1/runs"))
            .bearer_auth(&a)
            .header("Idempotency-Key", key)
            .json(&json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":invalid}))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), 400, "invalid admission {key}");
        let admitted: i64 = admin
            .query_one(&format!("SELECT count(*) FROM {namespace}.runs"), &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(admitted, 0, "invalid input creates no admission");
    }
    let unauthorized = http
        .post(format!("{origin}/v1/runs"))
        .json(&json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":input}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), 401);
    // Start media validation follows authentication and start-action policy,
    // even when the unsupported body is malformed. Refusals create no work.
    for content_type in [None, Some("text/plain"), Some("application/xml")] {
        for body in [
            json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":input}).to_string(),
            "{".to_string(),
        ] {
            for (credential, expected, code) in [
                (None, 401, "authentication.refused"),
                (Some(&op), 403, "operation.not-authorized"),
                (Some(&a), 415, "request.unsupported-media-type"),
            ] {
                let mut request = http
                    .post(format!("{origin}/v1/runs"))
                    .header("Idempotency-Key", "media-type-refusal")
                    .body(body.clone());
                if let Some(content_type) = content_type {
                    request = request.header("content-type", content_type);
                }
                if let Some(token) = credential {
                    request = request.bearer_auth(token);
                }
                let response = request.send().await.unwrap();
                let status = response.status();
                assert_eq!(response.headers()["cache-control"], "no-store");
                let problem: Value = response.json().await.unwrap();
                let admitted: i64 = admin
                    .query_one(&format!("SELECT count(*) FROM {namespace}.runs"), &[])
                    .await
                    .unwrap()
                    .get(0);
                let jobs: i64 = admin
                    .query_one(&format!("SELECT count(*) FROM {namespace}.jobs"), &[])
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(
                    (admitted, jobs),
                    (0, 0),
                    "media-type refusal {content_type:?} returned {status}"
                );
                assert_eq!(status, expected, "start media type {content_type:?}");
                assert_eq!(problem["code"], code);
            }
        }
    }
    let wrong_flow = http
        .post(format!("{origin}/v1/runs"))
        .bearer_auth(&a)
        .header("Idempotency-Key", "flow-refusal")
        .json(&json!({"workflow":"other-flow","workflowRevision":workflow_revision,"input":input}))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_flow.status(), 403);
    assert_eq!(
        wrong_flow.json::<Value>().await.unwrap()["code"],
        "operation.not-authorized"
    );
    // Exercise the actual post-commit audit failure, rather than constructing a
    // problem code: intent is accepted, admission commits, then response audit
    // refuses its accepted outcome. Recovery must keep the original idempotency key.
    {
        use registry_coordinator::{
            protected_state::StateKeys,
            store::{Store, StoreSecurity},
        };
        use registry_platform_audit::{AuditProfile, AuditWriter};
        use std::{collections::BTreeMap, sync::Mutex};
        struct RefuseAcceptedResponse(Arc<Mutex<Vec<Value>>>, &'static str);
        impl std::io::Write for RefuseAcceptedResponse {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let entry: Value = serde_json::from_slice(bytes)?;
                self.0.lock().unwrap().push(entry.clone());
                if entry["phase"] == "response"
                    && entry["record"]["action"] == self.1
                    && entry["record"]["outcome"] == "accepted"
                {
                    return Err(std::io::Error::other("injected response audit outage"));
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let state_key: [u8; 32] = fs::read(root_path.join("state-key"))
            .unwrap()
            .try_into()
            .unwrap();
        let admission_key: [u8; 32] = fs::read(root_path.join("admission-key"))
            .unwrap()
            .try_into()
            .unwrap();
        let failing = Arc::new(
            Store::open(
                runtime_url.as_str(),
                &namespace,
                StoreSecurity {
                    database_id: "router-test".into(),
                    keys: StateKeys::new(1, BTreeMap::from([(1, state_key)]), admission_key)
                        .unwrap(),
                    audit: AuditWriter::from_line_sink(
                        Box::new(RefuseAcceptedResponse(attempts.clone(), "admit")),
                        registry_platform_config::Posture::Production,
                    ),
                    audit_profile: AuditProfile::production_from_secret_bytes(
                        zeroize::Zeroizing::new(fs::read(root_path.join("audit-key")).unwrap()),
                    )
                    .unwrap(),
                },
                None,
            )
            .await
            .unwrap()
            .with_workflows_digest(recovery_flows.digest().to_owned()),
        );
        let (failing_origin, failing_task) = serve_fixture(HttpState {
            recovery_only: false,
            store: failing,
            runtime: recovery_runtime.clone(),
            workflows: recovery_flows.clone(),
            authenticator: recovery_authenticator.clone(),
            adapters: recovery_adapters.clone(),
        })
        .await;
        let bearer = token("producer", "audit-owner", "coordinator:start");
        let boundary_key = "k".repeat(256);
        let response = http
            .post(format!("{failing_origin}/v1/runs"))
            .bearer_auth(&bearer)
            .header("Idempotency-Key", &boundary_key)
            .json(&json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":input}))
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .unwrap();
        let status = response.status();
        assert_eq!(response.headers()["cache-control"], "no-store");
        let problem: Value = response.json().await.unwrap();
        assert_eq!(problem["code"], "audit.response-unavailable");
        assert_eq!(
            problem["detail"],
            "The operation may have completed, but its audited result could not be released. Inspect the run before repeating the operation."
        );
        assert!(problem.get("suggestedAction").is_none());
        {
            let entries = attempts.lock().unwrap();
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0]["phase"], "request");
            assert_eq!(entries[1]["phase"], "response");
            assert_eq!(entries[1]["record"]["outcome"], "accepted");
            assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
        }
        let persisted = admin
            .query_one(&format!("SELECT run_id, state FROM {namespace}.runs"), &[])
            .await
            .unwrap();
        let persisted_id: Uuid = persisted.get(0);
        assert_eq!(persisted.get::<_, String>(1), "running");
        let replay = http
            .post(format!("{origin}/v1/runs"))
            .bearer_auth(&bearer)
            .header("Idempotency-Key", &boundary_key)
            .json(&json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":input}))
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), 200);
        assert_eq!(
            replay.json::<Value>().await.unwrap()["runId"],
            persisted_id.to_string()
        );
        let count: i64 = admin
            .query_one(&format!("SELECT count(*) FROM {namespace}.runs"), &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            count, 1,
            "same-key recovery must not create another admission"
        );
        let status_attempts = Arc::new(Mutex::new(Vec::new()));
        let failing_status = Arc::new(
            Store::open(
                runtime_url.as_str(),
                &namespace,
                StoreSecurity {
                    database_id: "router-test".into(),
                    keys: StateKeys::new(1, BTreeMap::from([(1, state_key)]), admission_key)
                        .unwrap(),
                    audit: AuditWriter::from_line_sink(
                        Box::new(RefuseAcceptedResponse(status_attempts.clone(), "status")),
                        registry_platform_config::Posture::Production,
                    ),
                    audit_profile: AuditProfile::production_from_secret_bytes(
                        zeroize::Zeroizing::new(fs::read(root_path.join("audit-key")).unwrap()),
                    )
                    .unwrap(),
                },
                None,
            )
            .await
            .unwrap()
            .with_workflows_digest(recovery_flows.digest().to_owned()),
        );
        let (status_origin, status_task) = serve_fixture(HttpState {
            recovery_only: false,
            store: failing_status,
            runtime: recovery_runtime.clone(),
            workflows: recovery_flows.clone(),
            authenticator: recovery_authenticator.clone(),
            adapters: recovery_adapters.clone(),
        })
        .await;
        let response = http
            .get(format!("{status_origin}/v1/runs/{persisted_id}"))
            .bearer_auth(&bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 503);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let problem: Value = response.json().await.unwrap();
        assert_eq!(problem["code"], "audit.response-unavailable");
        assert!(problem.get("runId").is_none());
        {
            let entries = status_attempts.lock().unwrap();
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0]["phase"], "request");
            assert_eq!(entries[1]["phase"], "response");
            assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
            assert_eq!(entries[1]["record"]["action"], "status");
            assert_eq!(entries[1]["record"]["outcome"], "accepted");
        }
        status_task.abort();
        let _ = status_task.await;
        let cancelled = http
            .post(format!("{origin}/v1/runs/{persisted_id}/cancel"))
            .bearer_auth(&op)
            .json(&json!({"reasonCode":"request-withdrawn","operatorReference":"SETTLE-1"}))
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .unwrap();
        let cancel_status = cancelled.status();
        let cancelled: Value = cancelled.json().await.unwrap();
        assert_eq!(cancel_status, 200, "{cancelled}");
        // Fixture-owner cleanup isolates this completed regression from the
        // later retention/history assertions. Production recovery above kept
        // the admission identity; no runtime API removes it.
        assert_eq!(
            admin
                .execute(
                    &format!("DELETE FROM {namespace}.jobs WHERE run_id=$1"),
                    &[&persisted_id]
                )
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            admin
                .execute(
                    &format!("DELETE FROM {namespace}.runs WHERE run_id=$1"),
                    &[&persisted_id]
                )
                .await
                .unwrap(),
            1
        );
        failing_task.abort();
        let _ = failing_task.await;
        assert_eq!(
            status, 503,
            "post-success audit failure is unavailability, not a state conflict"
        );
    }
    let started = http
        .post(format!("{origin}/v1/runs"))
        .bearer_auth(&a)
        .header("Idempotency-Key", "stable-key")
        .json(&json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":input}))
        .send()
        .await
        .unwrap();
    let status = started.status();
    let body: Value = started.json().await.unwrap();
    assert_eq!(status, 200, "{body}");
    let id = body["runId"].as_str().unwrap();
    let audit_path = root_path.join("audit.jsonl");
    for (credential, run, expected, outcome) in [
        (&a, id.to_string(), 200, "accepted"),
        (&op, id.to_string(), 200, "accepted"),
        (&b, id.to_string(), 404, "unknown"),
        (&a, Uuid::new_v4().to_string(), 404, "unknown"),
    ] {
        assert_status_audit(
            &http,
            &origin,
            credential,
            &run,
            &audit_path,
            expected,
            outcome,
        )
        .await;
    }
    let mut denied_flow_runtime = (*recovery_runtime).clone();
    let denied_workflow = denied_flow_runtime
        .deployment
        .as_mut()
        .unwrap()
        .workflows
        .get_mut(&registry_platform_yaml::LocalId::new("delayed-follow-up").unwrap())
        .unwrap();
    denied_workflow.starting_profiles.clear();
    denied_workflow.operator_profiles.clear();
    denied_workflow.recovery_profiles.clear();
    let denied_flow_authenticator = Arc::new(
        denied_flow_runtime
            .deployment
            .as_ref()
            .unwrap()
            .authenticator(
                &denied_flow_runtime.secret_providers,
                denied_flow_runtime.development.as_ref(),
            )
            .await
            .unwrap(),
    );
    let (denied_origin, denied_task) = serve_fixture(HttpState {
        recovery_only: false,
        store: recovery_store.clone(),
        runtime: recovery_runtime.clone(),
        workflows: recovery_flows.clone(),
        authenticator: denied_flow_authenticator,
        adapters: recovery_adapters.clone(),
    })
    .await;
    admin
        .execute(
            &format!("UPDATE {namespace}.runs SET terminal_output=$2 WHERE run_id=$1"),
            &[
                &Uuid::parse_str(id).unwrap(),
                &json!({"invalid":"protected-state"}),
            ],
        )
        .await
        .unwrap();
    assert_run_flow_refused(&http, &denied_origin, &op, id, &audit_path).await;
    assert_status_audit(&http, &denied_origin, &a, id, &audit_path, 404, "unknown").await;
    for (method, suffix) in [
        (reqwest::Method::GET, "/inspect"),
        (reqwest::Method::GET, "/history"),
        (reqwest::Method::POST, "/retry-same"),
        (reqwest::Method::POST, "/cancel"),
        (reqwest::Method::POST, "/reconcile"),
    ] {
        let mut request = http
            .request(
                method.clone(),
                format!("{denied_origin}/v1/runs/{id}{suffix}"),
            )
            .bearer_auth(&a);
        if method == reqwest::Method::POST {
            request =
                request.json(&json!({"reasonCode":"incident","operatorReference":"DENIED-FLOW-1"}));
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 403, "requester {method} {suffix}");
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "operation.not-authorized"
        );
    }
    admin
        .execute(
            &format!("UPDATE {namespace}.runs SET terminal_output=NULL WHERE run_id=$1"),
            &[&Uuid::parse_str(id).unwrap()],
        )
        .await
        .unwrap();
    denied_task.abort();
    let _ = denied_task.await;
    // Authorization precedes semantic reason/retention validation. Each invalid
    // bounded request leaves the admitted run untouched and creates no hold.
    let long_ref = "x".repeat(65);
    for (payload, expected_pointer, expected_member, canary) in [
        (json!({"reasonCode": ""}), "/reasonCode", "reasonCode", None),
        (
            json!({"reasonCode": "free-text-canary"}),
            "/reasonCode",
            "reasonCode",
            Some("free-text-canary"),
        ),
        (
            json!({"reasonCode": "incident", "operatorReference": ""}),
            "/operatorReference",
            "operatorReference",
            None,
        ),
        (
            json!({"reasonCode": "incident", "operatorReference": long_ref}),
            "/operatorReference",
            "operatorReference",
            Some(long_ref.as_str()),
        ),
        (
            json!({"reasonCode": "incident", "operatorReference": "line\nfeed-canary"}),
            "/operatorReference",
            "operatorReference",
            Some("feed-canary"),
        ),
        (
            json!({"reasonCode": "incident", "operatorReference": "nul\0byte-canary"}),
            "/operatorReference",
            "operatorReference",
            Some("byte-canary"),
        ),
        (
            json!({"reasonCode": "other"}),
            "/operatorReference",
            "operatorReference",
            None,
        ),
    ] {
        for route in [format!("/v1/runs/{id}/cancel"), "/v1/restore-hold".into()] {
            for (credential, expected) in [(None, 401), (Some(&a), 403), (Some(&op), 400)] {
                let mut request = http.post(format!("{origin}{route}")).json(&payload);
                if let Some(token) = credential {
                    request = request.bearer_auth(token);
                }
                let response = request.send().await.unwrap();
                assert_eq!(response.status(), expected, "reason request {route}");
                if expected == 400 {
                    assert_eq!(response.headers()["cache-control"], "no-store");
                    let body: Value = response.json().await.unwrap();
                    assert_eq!(body["code"], "request.reason-invalid");
                    assert_eq!(body["pointer"], expected_pointer);
                    let detail = body["detail"].as_str().unwrap();
                    assert!(
                        detail.contains(expected_member),
                        "detail should name {expected_member}: {detail}"
                    );
                    if let Some(canary) = canary {
                        assert!(!body.to_string().contains(canary));
                    }
                }
            }
        }
    }
    for body in [
        json!({"before":Utc::now().to_rfc3339(),"limit":0}),
        json!({"before":Utc::now().to_rfc3339(),"limit":101}),
        json!({"before":(Utc::now()+chrono::Duration::hours(1)).to_rfc3339(),"limit":1}),
    ] {
        for (credential, expected) in [(None, 401), (Some(&a), 403), (Some(&op), 400)] {
            let mut request = http.post(format!("{origin}/v1/retention")).json(&body);
            if let Some(token) = credential {
                request = request.bearer_auth(token);
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), expected, "retention request");
            if expected == 400 {
                assert_eq!(
                    response.json::<Value>().await.unwrap()["code"],
                    "request.retention-invalid"
                );
            }
        }
    }
    let unchanged = http
        .get(format!("{origin}/v1/runs/{id}"))
        .bearer_auth(&a)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(unchanged["state"], "running");
    assert!(!admin
        .query_one(
            &format!("SELECT restore_hold FROM {namespace}.control WHERE id"),
            &[]
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
    for malformed in [
        "{",
        "[]",
        "{\"reasonCode\":[]} ",
        "{\"reasonCode\":\"incident\",\"reasonCode\":\"other\"}",
        "{\"reasonCode\":\"incident\",\"unknown\":true}",
    ] {
        for route in [
            format!("/v1/runs/{id}/cancel"),
            format!("/v1/runs/{id}/retry-same"),
            format!("/v1/runs/{id}/reconcile"),
            "/v1/restore-hold".into(),
            "/v1/release-restore-hold".into(),
            "/v1/release-admission-hold".into(),
            "/v1/complete-execution-recovery".into(),
            "/v1/retention".into(),
        ] {
            for (credential, expected) in [(None, 401), (Some(&a), 403), (Some(&op), 400)] {
                let mut request = http
                    .post(format!("{origin}{route}"))
                    .header("content-type", "application/json")
                    .body(malformed);
                if let Some(token) = credential {
                    request = request.bearer_auth(token);
                }
                let response = request.send().await.unwrap();
                assert_eq!(response.status(), expected, "malformed recovery {route}");
                let problem: Value = response.json().await.unwrap();
                assert!(!problem.to_string().contains("unknown"));
            }
        }
    }
    for content_type in [None, Some("text/plain"), Some("application/xml")] {
        for route in [format!("/v1/runs/{id}/cancel"), "/v1/retention".into()] {
            for (credential, expected) in [(None, 401), (Some(&a), 403), (Some(&op), 415)] {
                let mut request = http.post(format!("{origin}{route}")).body("{}");
                if let Some(content_type) = content_type {
                    request = request.header("content-type", content_type);
                }
                if let Some(token) = credential {
                    request = request.bearer_auth(token);
                }
                assert_eq!(request.send().await.unwrap().status(), expected);
            }
        }
    }
    for media in [
        "application/json; charset=utf-8",
        "application/problem+json",
    ] {
        let response = http
            .post(format!("{origin}/v1/runs/{id}/cancel"))
            .bearer_auth(&op)
            .header("content-type", media)
            .body("{\"reasonCode\":\"\"}")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400);
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "request.reason-invalid"
        );
    }
    // Observe this exact namespace's binding check waiting on the same guard
    // as admission/apply, rather than merely assuming a sleep proves locking.
    let (mut locker, locker_connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = locker_connection.await;
    });
    let lock = locker.transaction().await.unwrap();
    let lock_query = format!("SELECT id FROM {namespace}.admission_lock WHERE id FOR UPDATE");
    lock.query_one(&lock_query, &[]).await.unwrap();
    let checking = tokio::spawn({
        let store = recovery_store.clone();
        let runtime = drift.clone();
        let digest = recovery_flows.digest().to_owned();
        async move { deployment::check_serving(&store, &runtime, &digest).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5),async {
        loop {
            let waiting:bool=admin.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE query=$1 AND wait_event_type='Lock')",&[&lock_query]).await.unwrap().get(0);
            if waiting {break;}
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.unwrap();
    assert!(!checking.is_finished());
    lock.rollback().await.unwrap();
    assert_eq!(
        checking.await.unwrap().unwrap_err().code,
        "live-binding-conflict"
    );
    // Simulate the listener opened after the compatible empty startup above.
    // HTTP admission must rescan inside its insertion transaction, not rely on
    // that stale startup result or a separate pre-insert observation.
    let (drift_origin, drift_task) = serve_fixture(HttpState {
        recovery_only: false,
        store: recovery_store.clone(),
        runtime: Arc::new(drift.clone()),
        workflows: recovery_flows.clone(),
        authenticator: recovery_authenticator.clone(),
        adapters: recovery_adapters.clone(),
    })
    .await;
    let before_rows: i64 = admin
        .query_one(&format!("SELECT count(*) FROM {namespace}.runs"), &[])
        .await
        .unwrap()
        .get(0);
    let refused = http
        .post(format!("{drift_origin}/v1/runs"))
        .bearer_auth(&a)
        .header("Idempotency-Key", "drift-new-work")
        .json(&json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":input}))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 409);
    let refused = refused.text().await.unwrap();
    assert!(refused.contains("binding.live-conflict"), "{refused}");
    assert!(!refused.contains(id), "no run ID in an HTTP answer");
    assert_eq!(
        admin
            .query_one(&format!("SELECT count(*) FROM {namespace}.runs"), &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        before_rows
    );
    assert_eq!(
        http.get(format!("{drift_origin}/ready"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    drift_task.abort();
    let _ = drift_task.await;
    // A settled refusal is still recoverable through the original identity.
    // Apply must retain that run's bindings even while its job is dead-lettered.
    let run_id = Uuid::parse_str(id).unwrap();
    admin.execute(&format!("UPDATE {namespace}.jobs SET state='dead-lettered',attempt=1,next_attempt_at=NULL,dead_lettered_at=clock_timestamp() WHERE run_id=$1"), &[&run_id]).await.unwrap();
    admin.execute(&format!("UPDATE {namespace}.runs SET state='failed',completed_at=clock_timestamp() WHERE run_id=$1"), &[&run_id]).await.unwrap();
    let binding = recovery_runtime
        .binding_digest_for(&recovery_package.definition.workflow)
        .unwrap();
    assert!(
        recovery_store
            .inspect(run_id, &binding)
            .await
            .unwrap()
            .recovery
            .retry_allowed
    );
    let mut changed_binding = (*recovery_runtime).clone();
    let registry_coordinator::runtime::ConnectionConfig::Breg(bound_config) =
        changed_binding.connections.get_mut("applications").unwrap()
    else {
        panic!("BReg binding")
    };
    bound_config.base_url = "http://127.0.0.1:48888".parse().unwrap();
    // Real service processes refuse each supported binding drift before opening
    // their listener. None acquires product authority or dispatches a job.
    let service_path = root_path.join("service-runtime.yaml");
    let port = next_service_port();
    let service_origin = format!("http://127.0.0.1:{port}");
    let mut service_doc = doc.clone();
    service_doc["deployment"]["auditFile"] = json!(root_path.join("service-audit.jsonl"));
    service_doc["deployment"]["listener"]["bind"] = json!(format!("127.0.0.1:{port}"));
    let original_apps = service_doc["connections"]["applications"].clone();
    let connections: Vec<_> = recovery_package
        .definition
        .workflow
        .connections
        .keys()
        .collect();
    let conflicting = json!({
        "total": 1,
        "runIds": [id],
        "workflows": {"delayed-follow-up": {"runs": 1, "connections": connections}}
    });
    // A second connection beside the first leaves the live run as it is.
    service_doc["connections"]["applications-next"] = original_apps.clone();
    service_doc["connections"]["applications-next"]["baseUrl"] = json!("http://127.0.0.1:48888");
    fs::write(
        &service_path,
        serde_norway::to_string(&service_doc).unwrap(),
    )
    .unwrap();
    local_cli(&service_path, "deployment-status", true);
    let planned = local_cli(&service_path, "plan", true);
    assert!(planned.get("conflictingRuns").is_none(), "{planned}");
    service_doc["connections"]
        .as_object_mut()
        .unwrap()
        .remove("applications-next");
    for (member, value) in [
        ("baseUrl", json!("http://127.0.0.1:48888")),
        ("authorization.clientId", json!("other-reader")),
        ("authorization.scopes", json!(["other:read"])),
        (
            "authorization.taskAuthority",
            json!({"baseUrl":"http://127.0.0.1:48889","issuer":"urn:synthetic:casework","subject":"other-agent","exchangeAudience":"urn:synthetic:exchange","bootstrapResource":"urn:synthetic:casework"}),
        ),
    ] {
        service_doc["connections"]["applications"] = original_apps.clone();
        if let Some(field) = member.strip_prefix("authorization.") {
            service_doc["connections"]["applications"]["authorization"][field] = value;
        } else {
            service_doc["connections"]["applications"][member] = value;
        }
        fs::write(
            &service_path,
            serde_norway::to_string(&service_doc).unwrap(),
        )
        .unwrap();
        let mut child = spawn_service(&service_path, false);
        assert!(!await_service_exit(&mut child).await.success());
        let mut stderr = String::new();
        std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut stderr).unwrap();
        assert!(
            stderr.contains("live-binding-conflict"),
            "bounded startup refusal: {stderr}"
        );
        assert!(stderr.contains("--recovery-only"));
        // The service log stays free of run IDs. The operator's report has them.
        assert!(!stderr.contains(id), "{stderr}");
        for command in ["deployment-status", "apply"] {
            let report = local_cli(&service_path, command, false);
            assert_eq!(
                report["diagnostics"][0]["code"],
                "coordinator.command.live-binding-conflict"
            );
            assert_eq!(report["conflictingRuns"], conflicting);
        }
        // The plan reports the same before the restart, and still succeeds.
        let planned = local_cli(&service_path, "plan", true);
        assert_eq!(planned["conflictingRuns"], conflicting);
        assert_eq!(planned["appliesUnattended"], false);
        let reasons = planned["unattendedReasons"].as_array().unwrap();
        assert!(reasons
            .iter()
            .any(|reason| reason["code"] == "coordinator.unattended.live-binding-conflict"));
    }
    service_doc["connections"]["applications"] = original_apps.clone();
    service_doc["connections"]["applications"]["baseUrl"] = json!("http://127.0.0.1:48888");
    fs::write(
        &service_path,
        serde_norway::to_string(&service_doc).unwrap(),
    )
    .unwrap();
    let mut recovery_child = spawn_service(&service_path, true);
    let mut recovery_lines = stderr_lines(&mut recovery_child);
    let mut recovery_seen = Vec::new();
    await_service_start(&mut recovery_lines, &mut recovery_seen).await;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            assert!(
                recovery_child.try_wait().unwrap().is_none(),
                "recovery-only should remain available: {recovery_seen:#?}"
            );
            if http
                .get(format!("{service_origin}/health"))
                .timeout(std::time::Duration::from_millis(200))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        http.get(format!("{service_origin}/ready"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_service_running(&mut recovery_child, &mut recovery_lines, &mut recovery_seen).await;
    let recovery_start = http
        .post(format!("{service_origin}/v1/runs"))
        .bearer_auth(&a)
        .header("Idempotency-Key", "recovery-new-work")
        .json(&json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":input}))
        .send()
        .await
        .unwrap();
    assert_eq!(recovery_start.status(), 409);
    assert_eq!(
        recovery_start.json::<Value>().await.unwrap()["code"],
        "admission.recovery-only"
    );
    let protected = http
        .get(format!("{service_origin}/v1/runs/{id}/inspect"))
        .bearer_auth(&op)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(protected["recovery"]["retryAllowed"], false);
    assert_eq!(protected["recovery"]["reason"], "binding-changed");
    let retry = http
        .post(format!("{service_origin}/v1/runs/{id}/retry-same"))
        .bearer_auth(&op)
        .json(&json!({"reasonCode":"receiver-recovered","operatorReference":"BINDING-1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(retry.status(), 409);
    stop_service(&mut recovery_child).await;
    assert_eq!(
        admin
            .query_one(&format!("SELECT count(*) FROM {namespace}.runs"), &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        before_rows
    );
    assert_eq!(
        admin
            .query_one(
                &format!("SELECT attempt FROM {namespace}.jobs WHERE run_id=$1"),
                &[&run_id]
            )
            .await
            .unwrap()
            .get::<_, i16>(0),
        1
    );
    let migration = deployment::open_ctl(&recovery_runtime, true).await.unwrap();
    assert_eq!(
        deployment::apply(&migration, &changed_binding, &recovery_flows, &[], None)
            .await
            .unwrap_err()
            .code,
        "live-binding-conflict"
    );
    // Model the two cancellation states that still require recovery. These
    // flags do not create product effects, and apply must preserve their binding.
    for uncertain in [true, false] {
        admin
            .execute(
                &format!("UPDATE {namespace}.jobs SET uncertain=$2 WHERE run_id=$1"),
                &[&run_id, &uncertain],
            )
            .await
            .unwrap();
        admin.execute(&format!("UPDATE {namespace}.runs SET cancel_requested=true,state='attention',restore_review_required=$2 WHERE run_id=$1"), &[&run_id, &!uncertain]).await.unwrap();
        assert_eq!(
            deployment::apply(&migration, &changed_binding, &recovery_flows, &[], None)
                .await
                .unwrap_err()
                .code,
            "live-binding-conflict"
        );
    }
    admin
        .execute(
            &format!("UPDATE {namespace}.jobs SET uncertain=false WHERE run_id=$1"),
            &[&run_id],
        )
        .await
        .unwrap();
    admin.execute(&format!("UPDATE {namespace}.runs SET cancel_requested=false,state='failed',restore_review_required=false WHERE run_id=$1"), &[&run_id]).await.unwrap();
    assert_reapply_preserves_schema_and_work(
        &admin,
        &namespace,
        &migration,
        &recovery_runtime,
        &recovery_flows,
        &recovery_store,
    )
    .await;
    recovery_store.retry_same(run_id, &binding).await.unwrap();
    assert_eq!(
        recovery_store.status(run_id).await.unwrap().state,
        "running"
    );
    let replay = http
        .post(format!("{origin}/v1/runs"))
        .bearer_auth(&a)
        .header("Idempotency-Key", "stable-key")
        .json(&json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":input}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(body["runId"], replay["runId"]);
    let historical_project = root_path.join("historical-project");
    fs::create_dir(&historical_project).unwrap();
    for file in ["workflow.yaml", "procedure.bpmn"] {
        fs::write(
            historical_project.join(file),
            fs::read_to_string(project_path.join(file))
                .unwrap()
                .replace("delayed-follow-up", "historical-follow-up"),
        )
        .unwrap();
    }
    fs::copy(
        project_path.join("functions.rhai"),
        historical_project.join("functions.rhai"),
    )
    .unwrap();
    let historical =
        registry_coordinator::definition::Definition::load(&historical_project).unwrap();
    let owner = registry_coordinator::store::Actor {
        issuer: issuer.issuer().to_string(),
        subject: "owner-a".into(),
        client_id: "producer".into(),
        operator: false,
    };
    recovery_store
        .admit_owned(
            &historical,
            input.clone(),
            &owner,
            "historical-owned",
            &binding,
        )
        .await
        .unwrap();
    for bearer in [&a, &op] {
        let listed: Value = http
            .get(format!("{origin}/v1/runs?limit=1"))
            .bearer_auth(bearer)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(listed["runs"].as_array().unwrap().len(), 1);
        assert_eq!(
            listed["runs"][0]["runId"], id,
            "flow policy filters newer historical work before LIMIT"
        );
    }
    let hidden = http
        .get(format!("{origin}/v1/runs/{id}"))
        .bearer_auth(&b)
        .send()
        .await
        .unwrap();
    assert_eq!(hidden.status(), 404);
    let absent = http
        .get(format!("{origin}/v1/runs/{}", Uuid::new_v4()))
        .bearer_auth(&b)
        .send()
        .await
        .unwrap();
    assert_eq!(absent.status(), 404);
    // Each answer carries its own request's trace; every other member of a
    // hidden run's problem is the same as an absent run's.
    let without_trace = |mut problem: Value| {
        let trace = problem.as_object_mut().unwrap().remove("traceId").unwrap();
        assert_eq!(trace.as_str().unwrap().len(), 32);
        problem
    };
    let hidden = without_trace(hidden.json::<Value>().await.unwrap());
    assert_eq!(hidden["code"], "run.not-visible");
    assert_eq!(hidden, without_trace(absent.json::<Value>().await.unwrap()));
    let list = http
        .get(format!("{origin}/v1/runs"))
        .bearer_auth(&b)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert!(list["runs"].as_array().unwrap().is_empty());
    let denied = http
        .get(format!("{origin}/v1/runs/{id}/inspect"))
        .bearer_auth(&a)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);
    let inspect = http
        .get(format!("{origin}/v1/runs/{id}/inspect"))
        .bearer_auth(&op)
        .send()
        .await
        .unwrap();
    assert_eq!(inspect.status(), 200);
    assert!(!inspect.text().await.unwrap().contains("recordId"));
    let history = |query: &str| {
        let request = http
            .get(format!("{origin}/v1/runs/{id}/history{query}"))
            .bearer_auth(&op);
        async move { request.send().await.unwrap() }
    };
    let told = history("?limit=1").await;
    assert_eq!(told.status(), 200);
    assert_eq!(told.headers()["cache-control"], "no-store");
    let told = told.json::<Value>().await.unwrap();
    assert_eq!(told["runId"], *id);
    assert_eq!(told["workflowRevision"], body["workflowRevision"]);
    assert_eq!(told["complete"], true);
    assert_eq!(told["items"].as_array().unwrap().len(), 1);
    assert_eq!(told["items"][0]["kind"], "started");
    assert!(!told.to_string().contains("recordId"));
    for (query, code) in [
        ("?limit=0", "request.limit-out-of-range"),
        ("?limit=many", "request.invalid"),
        ("?cursor=another", "request.invalid"),
        ("?step=wait", "request.invalid"),
    ] {
        let refused = history(query).await;
        assert_eq!(refused.status(), 400, "{query}");
        assert_eq!(refused.json::<Value>().await.unwrap()["code"], code);
    }
    let duplicate = http
        .post(format!("{origin}/v1/runs"))
        .bearer_auth(&a)
        .header("Idempotency-Key", "duplicate")
        .header("content-type", "application/json")
        .body("{\"flow\":\"delayed-follow-up\",\"flow\":\"other\",\"input\":{}}")
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate.status(), 400);
    let terminal = http
        .post(format!("{origin}/v1/runs"))
        .bearer_auth(&a)
        .header("Idempotency-Key", "terminal-key")
        .json(&json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":input}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let terminal_id = terminal["runId"].as_str().unwrap();
    // Cancellation leaves a nonuncertain dead-lettered job settled; its retained
    // tombstone must never be decoded as a live definition during apply.
    let terminal_uuid = Uuid::parse_str(terminal_id).unwrap();
    admin.execute(&format!("UPDATE {namespace}.jobs SET state='dead-lettered',attempt=1,next_attempt_at=NULL,dead_lettered_at=clock_timestamp() WHERE run_id=$1"), &[&terminal_uuid]).await.unwrap();
    admin.execute(&format!("UPDATE {namespace}.runs SET state='failed',completed_at=clock_timestamp() WHERE run_id=$1"), &[&terminal_uuid]).await.unwrap();
    let cancelled = http
        .post(format!("{origin}/v1/runs/{terminal_id}/cancel"))
        .bearer_auth(&op)
        .json(&json!({"reasonCode":"request-withdrawn","operatorReference":"RETENTION-1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(cancelled.status(), 200);
    settle_handover(&http, &origin, &op, terminal_id).await;
    // The cancellation's completion time comes from the database clock, so
    // the cutoff does too.
    let cutoff = database_clock::retention_cutoff(&admin).await;
    let erased = http
        .post(format!("{origin}/v1/retention"))
        .bearer_auth(&op)
        .json(&json!({"before":cutoff.to_rfc3339(),"limit":100}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert!(erased["erased"].as_u64().unwrap() >= 1);
    let tombstone = http
        .get(format!("{origin}/v1/runs/{terminal_id}/inspect"))
        .bearer_auth(&op)
        .send()
        .await
        .unwrap();
    assert_eq!(tombstone.status(), 200);
    let tombstone: Value = tombstone.json().await.unwrap();
    assert_eq!(tombstone["recovery"]["retryAllowed"], false);
    assert_eq!(tombstone["recovery"]["reason"], "payload-erased");
    assert!(tombstone["run"]["output"].is_null());
    deployment::apply(&migration, &recovery_runtime, &recovery_flows, &[], None)
        .await
        .unwrap();
    let operator = registry_coordinator::store::Actor {
        issuer: issuer.issuer().to_string(),
        subject: "operator-1".into(),
        client_id: "operator".into(),
        operator: true,
    };
    recovery_store
        .cancel_owned(
            run_id,
            &operator,
            &attested_reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "settle-original-run",
            ),
        )
        .await
        .unwrap();
    recovery_store
        .resolve_follow_up_owned(
            run_id,
            &operator,
            &attested_reason(CoordinatorReasonCode::SettledOutOfBand, "office-1"),
        )
        .await
        .unwrap();
    // The journal names the person, the reason and the reference.
    let journal = recovery_store.audit_writer().path().unwrap().to_owned();
    let entries = audit_entries_for_action(&journal, "resolve-follow-up", false).unwrap();
    let request = entries
        .iter()
        .rfind(|entry| entry["phase"] == "request")
        .expect("closing the work is audited");
    assert_eq!(request["record"]["reasonCode"], "settled-out-of-band");
    assert_eq!(request["record"]["operatorReference"], "office-1");
    for person in ["actorRef", "runRef"] {
        assert!(request["record"][person].is_string(), "{person}");
    }
    // Settle the legitimately retained historical run before changing its
    // shared bindings; its policy must not be spoofed into the current flow.
    let historical_rows = recovery_store
        .list_owned(100, &operator, &["historical-follow-up".into()])
        .await
        .unwrap();
    for row in historical_rows {
        recovery_store
            .cancel_owned(
                row.run_id,
                &operator,
                &attested_reason(
                    CoordinatorReasonCode::RequestWithdrawn,
                    "settle-historical-run",
                ),
            )
            .await
            .unwrap();
        recovery_store
            .resolve_follow_up_owned(
                row.run_id,
                &operator,
                &attested_reason(CoordinatorReasonCode::SettledOutOfBand, "office-1"),
            )
            .await
            .unwrap();
    }
    // Settled history keeps its own binding identity after the active runtime
    // legitimately retires a connection. Use a real immutable historical
    // definition/version and owned admission, then actual cancellation.
    let retired_project = root_path.join("retired-project");
    fs::create_dir(&retired_project).unwrap();
    let mut retired_workflow: Value = yaml_value(
        &fs::read_to_string(project_path.join("workflow.yaml")).unwrap(),
        registry_coordinator::authoring::API_VERSION,
        registry_coordinator::authoring::KIND,
    )
    .unwrap();
    retired_workflow["project"]["version"] = json!("retired-v1");
    fs::write(
        retired_project.join("workflow.yaml"),
        serde_norway::to_string(&retired_workflow)
            .unwrap()
            .replace("applications", "retired-applications"),
    )
    .unwrap();
    for file in ["functions.rhai", "procedure.bpmn"] {
        fs::copy(project_path.join(file), retired_project.join(file)).unwrap();
    }
    let retired_definition =
        registry_coordinator::definition::Definition::load(&retired_project).unwrap();
    let mut original_retired_runtime = (*recovery_runtime).clone();
    original_retired_runtime.connections.insert(
        "retired-applications".into(),
        original_retired_runtime.connections["applications"].clone(),
    );
    let retired_binding = original_retired_runtime
        .binding_digest_for(&retired_definition.workflow)
        .unwrap();
    let retired_run = recovery_store
        .admit_runtime_owned(
            &retired_definition,
            input.clone(),
            &operator,
            "retired-history",
            &retired_binding,
            &original_retired_runtime,
            &retired_definition.digest,
        )
        .await
        .unwrap();
    recovery_store
        .cancel_owned(
            retired_run,
            &operator,
            &attested_reason(
                CoordinatorReasonCode::RequestWithdrawn,
                "retire-settled-work",
            ),
        )
        .await
        .unwrap();
    // The office's open work keeps the connection until it is settled.
    let refused = deployment::apply(&migration, &recovery_runtime, &recovery_flows, &[], None)
        .await
        .unwrap_err();
    assert_eq!(refused.code, "live-binding-conflict");
    recovery_store
        .resolve_follow_up_owned(
            retired_run,
            &operator,
            &attested_reason(CoordinatorReasonCode::SettledOutOfBand, "office-2"),
        )
        .await
        .unwrap();
    assert!(recovery_runtime
        .binding_digest_for(&retired_definition.workflow)
        .is_err());
    deployment::apply(&migration, &recovery_runtime, &recovery_flows, &[], None)
        .await
        .unwrap();
    let retired_inspection = http
        .get(format!("{origin}/v1/runs/{retired_run}/inspect"))
        .bearer_auth(&op)
        .send()
        .await
        .unwrap();
    assert_eq!(retired_inspection.status(), 200);
    let retired_inspection: Value = retired_inspection.json().await.unwrap();
    assert_eq!(retired_inspection["run"]["bindingDigest"], retired_binding);
    assert_eq!(retired_inspection["recovery"]["retryAllowed"], false);
    // Test the settled-state classification independently of convenient labels.
    // These transitions are fixture-only, preserve encrypted history, and never
    // call an adapter or fabricate receipt proof.
    for (run_state, job_state) in [
        ("finished", "delivered"),
        ("failed", "delivered"),
        ("expired", "expired"),
        ("cancelled", "dead-lettered"),
        ("cancelled-after-effect", "delivered"),
    ] {
        admin.execute(&format!("UPDATE {namespace}.runs SET state=$2,cancel_requested=$3,restore_review_required=false WHERE run_id=$1"), &[&retired_run,&run_state,&run_state.starts_with("cancelled")]).await.unwrap();
        fixture_job_state(&admin, &namespace, retired_run, job_state, false).await;
        let inspection = http
            .get(format!("{origin}/v1/runs/{retired_run}/inspect"))
            .bearer_auth(&op)
            .send()
            .await
            .unwrap();
        assert_eq!(inspection.status(), 200, "settled {run_state}/{job_state}");
        let inspection: Value = inspection.json().await.unwrap();
        assert_eq!(inspection["recovery"]["retryAllowed"], false);
        deployment::check_serving(&recovery_store, &recovery_runtime, recovery_flows.digest())
            .await
            .unwrap();
    }
    // A handover marks a run as ended, and a recoverable failure has none.
    admin
        .execute(
            &format!("DELETE FROM {namespace}.run_work WHERE run_id=$1"),
            &[&retired_run],
        )
        .await
        .unwrap();
    for (run_state, job_state, uncertain, review) in [
        ("cancelled", "unknown", true, false),
        ("failed", "dead-lettered", false, false),
        ("failed", "delivered", true, false),
        ("finished", "pending", false, false),
        ("cancelled", "expired", false, true),
    ] {
        admin.execute(&format!("UPDATE {namespace}.runs SET state=$2,cancel_requested=$3,restore_review_required=$4 WHERE run_id=$1"), &[&retired_run,&run_state,&run_state.starts_with("cancelled"),&review]).await.unwrap();
        fixture_job_state(&admin, &namespace, retired_run, job_state, uncertain).await;
        let inspection = http
            .get(format!("{origin}/v1/runs/{retired_run}/inspect"))
            .bearer_auth(&op)
            .send()
            .await
            .unwrap();
        assert_eq!(
            inspection.status(),
            409,
            "protected {run_state}/{job_state}"
        );
        assert_eq!(
            deployment::check_serving(&recovery_store, &recovery_runtime, recovery_flows.digest())
                .await
                .unwrap_err()
                .code,
            "live-binding-conflict"
        );
    }
    // A person looked at the receiver of this command in doubt and ended the
    // run, so its connection may change. Without that word it may not.
    admin.execute(&format!("UPDATE {namespace}.runs SET state='cancelled-after-effect',cancel_requested=true,restore_review_required=false WHERE run_id=$1"), &[&retired_run]).await.unwrap();
    for (code, served) in [("receiver-checked", true), ("lease-lapsed", false)] {
        fixture_job_state(&admin, &namespace, retired_run, "expired", true).await;
        admin
            .execute(
                &format!("UPDATE {namespace}.jobs SET failure_code=$2 WHERE run_id=$1"),
                &[&retired_run, &code],
            )
            .await
            .unwrap();
        let checked =
            deployment::check_serving(&recovery_store, &recovery_runtime, recovery_flows.digest())
                .await;
        let refused = checked.err().map(|error| error.code);
        let expected = (!served).then_some("live-binding-conflict");
        assert_eq!(refused.as_deref(), expected, "{code}");
    }
    admin.execute(&format!("UPDATE {namespace}.runs SET state='cancelled',cancel_requested=true,restore_review_required=false WHERE run_id=$1"), &[&retired_run]).await.unwrap();
    fixture_job_state(&admin, &namespace, retired_run, "expired", false).await;
    // With every old run settled, the normal service can start with the retired
    // connection absent, and the real authenticated inspector remains usable.
    service_doc["connections"]["applications"] = original_apps;
    fs::write(
        &service_path,
        serde_norway::to_string(&service_doc).unwrap(),
    )
    .unwrap();
    let mut normal_child = spawn_service(&service_path, false);
    let mut normal_lines = stderr_lines(&mut normal_child);
    let mut normal_seen = Vec::new();
    await_service_start(&mut normal_lines, &mut normal_seen).await;
    probe_service_readiness(&http, &service_origin, std::time::Duration::from_secs(10))
        .await
        .unwrap_or_else(|diagnostic| {
            panic!(
                "normal service was not ready: {diagnostic}; child_exit={:?}; {normal_seen:#?}",
                normal_child.try_wait().unwrap(),
            );
        });
    assert_service_running(&mut normal_child, &mut normal_lines, &mut normal_seen).await;
    let inspection = http
        .get(format!("{service_origin}/v1/runs/{retired_run}/inspect"))
        .bearer_auth(&op)
        .send()
        .await
        .unwrap();
    assert_eq!(inspection.status(), 200);
    assert_eq!(
        inspection.json::<Value>().await.unwrap()["recovery"]["retryAllowed"],
        false
    );
    stop_service(&mut normal_child).await;
    deployment::apply(&migration, &changed_binding, &recovery_flows, &[], None)
        .await
        .unwrap();
    deployment::apply(&migration, &recovery_runtime, &recovery_flows, &[], None)
        .await
        .unwrap();
    let held = http
        .post(format!("{origin}/v1/restore-hold"))
        .bearer_auth(&op)
        .json(&json!({"reasonCode":"database-restore","operatorReference":"RESTORE-1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(held.status(), 200);
    assert_eq!(
        http.get(format!("{origin}/ready"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    let blocked = http
        .post(format!("{origin}/v1/runs"))
        .bearer_auth(&a)
        .header("Idempotency-Key", "another")
        .json(&json!({"workflow":"delayed-follow-up","workflowRevision":workflow_revision,"input":input}))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 409);
    let doctor = http
        .get(format!("{origin}/v1/doctor"))
        .bearer_auth(&op)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(doctor["state"]["admissionsHold"], true);
    let no_attestation=http.post(format!("{origin}/v1/release-admission-hold")).bearer_auth(&op).json(&json!({"reasonCode":"database-restore","operatorReference":"RESTORE-1","admissionHistoryComplete":false,"priorDeploymentFenced":true})).send().await.unwrap();
    assert_eq!(no_attestation.status(), 409);
    let missing_execution=http.post(format!("{origin}/v1/complete-execution-recovery")).bearer_auth(&op).json(&json!({"reasonCode":"database-restore","operatorReference":"RESTORE-1","executionHistoryComplete":false,"priorDeploymentFenced":true})).send().await.unwrap();
    assert_eq!(missing_execution.status(), 409);
    task.abort();
    let _ = task.await;
    // Terminal tombstones retain the original computed revision. An authored
    // version label cannot block activation of a different reviewed revision.
    let erased: bool=admin.query_one(&format!("SELECT snapshot IS NULL AND payload_erased_at IS NOT NULL FROM {namespace}.runs WHERE run_id=$1"),&[&terminal_uuid]).await.unwrap().get(0);
    assert!(erased);
    let count_before: i64 = admin
        .query_one(
            &format!("SELECT count(*) FROM {namespace}.coordinator_activations"),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let source = project_path.join("functions.rhai");
    fs::write(
        &source,
        format!(
            "{}\n// Different immutable definition under the same version.\n",
            fs::read_to_string(&source).unwrap()
        ),
    )
    .unwrap();
    let changed_package_path = root_path.join("changed-version-package");
    let changed_digest = deployment::package(&project_path, &changed_package_path).unwrap();
    let mut changed_definition_runtime = (*recovery_runtime).clone();
    changed_definition_runtime
        .deployment
        .as_mut()
        .unwrap()
        .workflows
        .get_mut(&registry_platform_yaml::LocalId::new("delayed-follow-up").unwrap())
        .unwrap()
        .package = PackageConfig {
        root: changed_package_path,
        expected_digest: Some(changed_digest),
    };
    let changed_definition_flows =
        deployment::load_workflows(deployment::config(&changed_definition_runtime).unwrap())
            .unwrap();
    let planned = deployment::plan(
        &recovery_store,
        &changed_definition_runtime,
        &changed_definition_flows,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(planned["workflows"][0]["change"], "replace");
    deployment::apply(
        &migration,
        &changed_definition_runtime,
        &changed_definition_flows,
        &[],
        None,
    )
    .await
    .unwrap();
    let count_after: i64 = admin
        .query_one(
            &format!("SELECT count(*) FROM {namespace}.coordinator_activations"),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        count_before + 1,
        count_after,
        "a changed revision appends one activation without reinterpreting history"
    );
    let active: Option<String> = admin
        .query_one(
            &format!("SELECT active_flows_digest FROM {namespace}.control WHERE id"),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(active.as_deref(), Some(changed_definition_flows.digest()));
    let workflow_path = project_path.join("workflow.yaml");
    let mut workflow: Value = yaml_value(
        &fs::read_to_string(&workflow_path).unwrap(),
        registry_coordinator::authoring::API_VERSION,
        registry_coordinator::authoring::KIND,
    )
    .unwrap();
    workflow["project"]["version"] = json!("v2");
    fs::write(&workflow_path, serde_norway::to_string(&workflow).unwrap()).unwrap();
    let next_package_path = root_path.join("next-version-package");
    let next_digest = deployment::package(&project_path, &next_package_path).unwrap();
    changed_definition_runtime
        .deployment
        .as_mut()
        .unwrap()
        .workflows
        .get_mut(&registry_platform_yaml::LocalId::new("delayed-follow-up").unwrap())
        .unwrap()
        .package = PackageConfig {
        root: next_package_path,
        expected_digest: Some(next_digest),
    };
    let next_flows =
        deployment::load_workflows(deployment::config(&changed_definition_runtime).unwrap())
            .unwrap();
    let next_package = next_flows.get("delayed-follow-up").unwrap().clone();
    let planned = deployment::plan(
        &recovery_store,
        &changed_definition_runtime,
        &next_flows,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(planned["workflows"][0]["change"], "replace", "{planned}");
    deployment::apply(
        &migration,
        &changed_definition_runtime,
        &next_flows,
        &[],
        None,
    )
    .await
    .unwrap();
    // The existing fixture service owns its durable audit writer. Reuse that
    // custody while pinning the replacement service view to the new package.
    let next_store = recovery_store
        .as_ref()
        .clone()
        .with_workflows_digest(next_flows.digest().to_owned());
    let recovery_reason = attested_reason(
        CoordinatorReasonCode::DatabaseRestore,
        "complete-fenced-history",
    );
    next_store
        .complete_execution_recovery(&operator, &recovery_reason, true, true)
        .await
        .unwrap();
    next_store
        .release_restore_hold(&operator, &recovery_reason)
        .await
        .unwrap();
    next_store
        .release_admission_hold(&operator, &recovery_reason, true, true)
        .await
        .unwrap();
    let next_binding = changed_definition_runtime
        .binding_digest_for(&next_package.definition.workflow)
        .unwrap();
    let recovered_tombstone = next_store
        .admit_runtime_owned(
            &next_package.definition,
            input.clone(),
            &owner,
            "terminal-key",
            &next_binding,
            &changed_definition_runtime,
            &workflow_revision,
        )
        .await
        .unwrap();
    assert_eq!(recovered_tombstone, terminal_uuid);
    let reinterpreted = next_store
        .admit_runtime_owned(
            &next_package.definition,
            input.clone(),
            &owner,
            "terminal-key",
            &next_binding,
            &changed_definition_runtime,
            &next_package.definition.digest,
        )
        .await
        .unwrap_err();
    assert_eq!(reinterpreted.code, "start-conflict");
    next_store
        .admit_owned(
            &next_package.definition,
            input.clone(),
            &operator,
            "next-version-admission",
            &changed_definition_runtime
                .binding_digest_for(&next_package.definition.workflow)
                .unwrap(),
        )
        .await
        .unwrap();
    drop(runtime_client);
    issuer.stop().await;
    admin
        .batch_execute(&format!(
            "DROP SCHEMA {namespace} CASCADE; DROP ROLE {role}"
        ))
        .await
        .unwrap();
}

fn yaml_value(
    text: &str,
    api_version: &str,
    kind: &str,
) -> std::result::Result<Value, registry_platform_yaml::Report> {
    use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};
    let versions = [ApiVersion::current(api_version)];
    let format = FormatSpec {
        kind,
        envelope: EnvelopeRule::ApiVersionKind {
            api_versions: &versions,
            retired_api_versions: &[],
        },
        removed_keys: &[],
    };
    Reader::new("fixture.yaml")
        .read(text.as_bytes(), &Expect::one(&format))
        .map(|document| document.to_json_value())
}

const DELAYED: &str = "delayed-follow-up";
const GOVERNED: &str = "governed-action-follow-up";
const ROTATED_STATE_KEY: [u8; 32] = [84; 32];

/// One disposable namespace, role, key set and issuer for a deployment that
/// serves the delayed and governed follow-up example workflows side by side.
type WorkflowProfileLists = (Vec<String>, Vec<String>, Vec<String>);

struct TwoFlowFixture {
    admin: tokio_postgres::Client,
    database: String,
    _root: failed_fixture::FixtureDirectory,
    root_path: std::path::PathBuf,
    role: String,
    namespace: String,
    issuer: TestAuthorizationServer,
    doc: Value,
    delayed_project: std::path::PathBuf,
    workflow_profiles: std::collections::BTreeMap<String, WorkflowProfileLists>,
}

impl TwoFlowFixture {
    async fn start() -> Self {
        Self::start_in(
            std::env::var("COORDINATOR_TEST_DATABASE_URL")
                .expect("COORDINATOR_TEST_DATABASE_URL names a disposable PostgreSQL 17+ database"),
        )
        .await
    }

    async fn start_in(database: String) -> Self {
        let (admin, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let root = failed_fixture::FixtureDirectory::new(tempfile::tempdir().unwrap());
        let root_path = root.path().canonicalize().unwrap();
        let suffix = Uuid::new_v4().simple().to_string();
        let role = format!("coord_{suffix}");
        let namespace = format!("coordinator_{suffix}");
        let password = Uuid::new_v4().simple().to_string();
        admin.batch_execute(&format!("CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS")).await.unwrap();
        let mut runtime_url = url::Url::parse(&database).unwrap();
        runtime_url.set_username(&role).unwrap();
        runtime_url.set_password(Some(&password)).unwrap();
        private(
            &root_path.join("runtime-url"),
            runtime_url.as_str().as_bytes(),
        );
        private(&root_path.join("migration-url"), database.as_bytes());
        for (name, byte) in [("state-key", 81), ("admission-key", 82), ("audit-key", 83)] {
            private(&root_path.join(name), &[byte; 32]);
        }
        for name in ["reader-jwk", "notices-jwk"] {
            private(
                &root_path.join(name),
                registry_platform_testing::fixtures::ED25519_PRIVATE_JWK.as_bytes(),
            );
        }
        let clients = [
            "producer-a",
            "producer-b",
            "producer-wide",
            "operator-a",
            "operator-b",
            "operator",
            "deployment-operator",
        ];
        let mut builder = TestAuthorizationServer::builder()
            .with_signing_key(generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap());
        for client in clients {
            builder = builder.client(TestClient::new(client));
        }
        let issuer = builder.start().await;
        let mut doc: Value = yaml_value(
            include_str!("../../../products/coordinator/examples/two-flow-runtime.yaml"),
            registry_coordinator::runtime::API_VERSION,
            registry_coordinator::runtime::KIND,
        )
        .unwrap();
        doc["namespace"] = json!(namespace);
        doc["secretProviders"]["file"]["root"] = json!(&root_path);
        doc["database"]["runtimeUrlRef"] = json!("secret:file/runtime-url");
        doc["database"]["migrationUrlRef"] = json!("secret:file/migration-url");
        doc["database"]
            .as_object_mut()
            .unwrap()
            .remove("caBundleRef");
        doc["database"]["transport"] = json!("loopback-plaintext");
        let d = &mut doc["deployment"];
        d.as_object_mut().unwrap().remove("packages");
        d["databaseId"] = json!("two-flow-test");
        d["runtimeRole"] = json!(role);
        d["operatorProfiles"] = json!(["operator-a", "operator", "deployment-operator"]);
        d["recoveryProfiles"] = json!(["operator-a", "operator", "deployment-operator"]);
        d["listener"] = json!({"bind":"127.0.0.1:0","tlsTermination":"loopback-plaintext"});
        d["auditFile"] = json!(root_path.join("audit.jsonl"));
        d["stateKeys"] = json!({"1":{"keyRef":"secret:file/state-key"}});
        d["admissionKeyRef"] = json!("secret:file/admission-key");
        d["auditKeyRef"] = json!("secret:file/audit-key");
        let producer = |client: &str, subjects: Value| json!({"actsAs":"requester","requesterClients":[client],"subjects":subjects,"requiredScopes":["coordinator:start"]});
        let operator = |client: &str, subjects: Value| json!({"actsAs":"operator","requesterClients":[client],"subjects":subjects,"requiredScopes":["coordinator:operate"]});
        d["authentication"] = json!({
            "issuers": {"main": {
                "issuer": issuer.issuer(),
                "audience": "urn:coordinator:test",
                "scopeClaim": "scope",
                "jwksSource": {"type": "uri", "uri": issuer.jwks_uri()},
                "allowedClients": "from-access-profiles",
            }},
            "accessProfiles": {
                "producer-a": producer("producer-a", json!(["owner-a", "shared-subject", "check-producer"])),
                "producer-b": producer("producer-b", json!(["owner-b"])),
                "producer-wide": producer("producer-wide", json!(["owner-wide", "shared-subject"])),
                "operator-a": operator("operator-a", json!(["operator-a"])),
                "operator-b": operator("operator-b", json!(["operator-b"])),
                "operator": operator("operator", json!(["operator", "sdk-owner"])),
                "deployment-operator": operator("deployment-operator", json!(["deployment-operator"])),
            },
        });
        let workflow_profiles = std::collections::BTreeMap::from([
            (
                DELAYED.to_owned(),
                (
                    vec!["producer-a".to_owned(), "producer-wide".to_owned()],
                    vec!["operator-a".to_owned(), "operator".to_owned()],
                    vec!["operator-a".to_owned(), "operator".to_owned()],
                ),
            ),
            (
                GOVERNED.to_owned(),
                (
                    vec!["producer-b".to_owned(), "producer-wide".to_owned()],
                    vec!["operator".to_owned()],
                    vec!["operator".to_owned()],
                ),
            ),
        ]);
        let delayed_project = root_path.join("delayed-project");
        project::init(&delayed_project, Some("delayed-follow-up")).unwrap();
        Self {
            admin,
            database,
            _root: root,
            root_path,
            role,
            namespace,
            issuer,
            doc,
            delayed_project,
            workflow_profiles,
        }
    }

    fn configure_call_context(&mut self) -> CallContextSigner {
        let mut key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
        key.kid = Some("session".into());
        let domain = "https://session.example.test";
        private(
            &self.root_path.join("session.json"),
            registry_platform_testing::jwks_from_private_jwk(&key)
                .to_string()
                .as_bytes(),
        );
        self.doc["deployment"]["authentication"]["callContext"] = json!({
            "trustDomain": domain,
            "jwksSource": {"type": "static", "documentRef": "secret:file/session.json"}
        });
        CallContextSigner::from_private_jwk(domain, key).unwrap()
    }

    fn rename_profile(&mut self, old: &str, new: &str) {
        let profiles = self.doc["deployment"]["authentication"]["accessProfiles"]
            .as_object_mut()
            .unwrap();
        let profile = profiles.remove(old).unwrap();
        profiles.insert(new.to_owned(), profile);
        for key in ["operatorProfiles", "recoveryProfiles"] {
            if let Some(list) = self.doc["deployment"][key].as_array_mut() {
                for item in list {
                    if item.as_str() == Some(old) {
                        *item = json!(new);
                    }
                }
            }
        }
        for (starting, operators, recovery) in self.workflow_profiles.values_mut() {
            for list in [starting, operators, recovery] {
                for item in list.iter_mut() {
                    if item == old {
                        *item = new.to_owned();
                    }
                }
            }
        }
    }

    /// Package a project and return its pin.
    fn pin(&self, project: &std::path::Path, name: &str) -> Value {
        let root = self.root_path.join(name);
        let digest = deployment::package(project, &root).unwrap();
        json!({"root": root, "expectedDigest": digest})
    }

    fn governed_project() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples")
            .join(GOVERNED)
    }

    /// Write one runtime document listing `(workflow_id, pin)` entries under
    /// `deployment.workflows` without restoring packages in the current process.
    fn write_runtime_file(&self, name: &str, entries: &[(&str, &Value)]) -> std::path::PathBuf {
        let mut doc = self.doc.clone();
        doc["deployment"]
            .as_object_mut()
            .unwrap()
            .remove("packages");
        let mut workflows_map = serde_json::Map::new();
        for (workflow_id, pin) in entries {
            let (starting, operators, recovery) = self
                .workflow_profiles
                .get(*workflow_id)
                .cloned()
                .unwrap_or_else(|| {
                    (
                        vec!["producer-wide".to_owned()],
                        vec!["operator".to_owned()],
                        vec!["operator".to_owned()],
                    )
                });
            workflows_map.insert(
                (*workflow_id).to_owned(),
                json!({
                    "package": pin,
                    "startingProfiles": starting,
                    "operatorProfiles": operators,
                    "recoveryProfiles": recovery,
                }),
            );
        }
        for (id, entry) in &mut workflows_map {
            if let Some(policies) =
                self.doc["deployment"]["workflows"][id].get("lateDecisionPolicies")
            {
                entry["lateDecisionPolicies"] = policies.clone();
            }
        }
        doc["deployment"]["workflows"] = Value::Object(workflows_map);
        let path = self.root_path.join(name);
        fs::write(&path, serde_norway::to_string(&doc).unwrap()).unwrap();
        path
    }

    /// Write one runtime document listing `packages` under `deployment.workflows`
    /// and load it with its workflows.
    fn runtime(
        &self,
        name: &str,
        packages: Value,
    ) -> (
        std::path::PathBuf,
        Arc<RuntimeConfig>,
        Arc<deployment::Workflows>,
    ) {
        let packages = packages.as_array().unwrap();
        let workflow_ids: Vec<String> = packages
            .iter()
            .map(|pin| {
                let pkg = PackageConfig {
                    root: std::path::PathBuf::from(pin["root"].as_str().unwrap()),
                    expected_digest: pin["expectedDigest"].as_str().map(ToOwned::to_owned),
                };
                deployment::load_package(&pkg)
                    .unwrap()
                    .definition
                    .workflow
                    .id
                    .clone()
            })
            .collect();
        let entries: Vec<(&str, &Value)> = workflow_ids
            .iter()
            .zip(packages.iter())
            .map(|(workflow_id, pin)| (workflow_id.as_str(), pin))
            .collect();
        let path = self.write_runtime_file(name, &entries);
        let runtime = Arc::new(RuntimeConfig::load(&path).unwrap());
        let workflows =
            Arc::new(deployment::load_workflows(deployment::config(&runtime).unwrap()).unwrap());
        (path, runtime, workflows)
    }

    fn token(&self, client: &str, subject: &str, scope: &str) -> String {
        self.issuer.issue_access_token(
            client,
            subject,
            "urn:coordinator:test",
            scope,
            Utc::now().timestamp() + 300,
        )
    }

    async fn active_flows(&self) -> Value {
        self.admin
            .query_one(
                &format!("SELECT active_flows FROM {}.control", self.namespace),
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn activations(&self) -> i64 {
        self.admin
            .query_one(
                &format!(
                    "SELECT count(*) FROM {}.coordinator_activations",
                    self.namespace
                ),
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn run_rows(&self, flow: &str) -> Value {
        self.admin
            .query_one(
                &format!("SELECT jsonb_build_object('runs',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.run_id) FROM {0}.runs r WHERE r.workflow_id=$1),'jobs',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.run_id,j.step) FROM {0}.jobs j JOIN {0}.runs r ON r.run_id=j.run_id WHERE r.workflow_id=$1))", self.namespace),
                &[&flow],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// Edit the runtime document to add state key version 2 and make it the
    /// active version, the way an operator rotates the payload state key.
    fn rotate_state_keys(&mut self) {
        private(&self.root_path.join("state-key-2"), &ROTATED_STATE_KEY);
        self.doc["deployment"]["stateKeys"]["2"] = json!({"keyRef":"secret:file/state-key-2"});
        self.doc["deployment"]["activeStateKey"] = json!(2);
    }

    /// Every value a custody refusal must never print: the commitments the
    /// control row registers, and each key's bytes as raw text, hex and base64.
    async fn custody_secrets(&self) -> Vec<String> {
        use base64::Engine as _;
        let row = self
            .admin
            .query_one(
                &format!(
                    "SELECT admission_key_commitment,state_key_commitments FROM {}.control",
                    self.namespace
                ),
                &[],
            )
            .await
            .unwrap();
        let mut secrets = vec![row.get::<_, String>(0)];
        secrets.extend(
            row.get::<_, Value>(1)
                .as_object()
                .unwrap()
                .values()
                .map(|commitment| commitment.as_str().unwrap().to_owned()),
        );
        for key in [[81; 32], [82; 32], ROTATED_STATE_KEY] {
            secrets.push(String::from_utf8_lossy(&key).into_owned());
            secrets.push(hex::encode(key));
            secrets.push(base64::engine::general_purpose::STANDARD_NO_PAD.encode(key));
        }
        secrets
    }

    /// Seal `snapshot` over a run's retained snapshot under `key`, as state
    /// key version 1 would hold it.
    async fn replace_snapshot(&self, run: Uuid, snapshot: &str, key: &[u8; 32]) {
        use base64::Engine as _;
        use registry_platform_crypto::sealed_value::{seal, Context};
        let id = run.to_string();
        let envelope = seal(
            key,
            &Context {
                domain: "registry-coordinator/state/v1",
                // The fixture's databaseId, which every sealed value binds.
                scope: &["two-flow-test", &id, "snapshot", ""],
                key_version: 1,
            },
            &serde_json::to_vec(snapshot).unwrap(),
        )
        .unwrap();
        let sealed = json!({"sealedCoordinatorV1":base64::engine::general_purpose::STANDARD.encode(envelope)});
        self.set_sealed_snapshot(run, &sealed).await;
    }

    async fn sealed_snapshot(&self, run: Uuid) -> Value {
        self.admin
            .query_one(
                &format!(
                    "SELECT snapshot FROM {}.runs WHERE run_id=$1",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn set_sealed_snapshot(&self, run: Uuid, sealed: &Value) {
        let changed = self
            .admin
            .execute(
                &format!(
                    "UPDATE {}.runs SET snapshot=$2 WHERE run_id=$1",
                    self.namespace
                ),
                &[&run, sealed],
            )
            .await
            .unwrap();
        assert_eq!(changed, 1);
    }

    /// The run's state and failure code, and its current step's job state,
    /// attempt count, prepared command and uncertainty.
    async fn run_progress(
        &self,
        run: Uuid,
    ) -> (String, Option<String>, String, String, i16, bool, bool) {
        let row = self
            .admin
            .query_one(
                &format!("SELECT r.state,r.failure_code,r.step,j.state,j.attempt,j.command IS NOT NULL,j.uncertain FROM {0}.runs r JOIN {0}.jobs j ON j.run_id=r.run_id AND j.step=r.step WHERE r.run_id=$1", self.namespace),
                &[&run],
            )
            .await
            .unwrap();
        (
            row.get(0),
            row.get(1),
            row.get(2),
            row.get(3),
            row.get(4),
            row.get(5),
            row.get(6),
        )
    }

    async fn reconnect_runtime_role(&self) {
        self.admin
            .batch_execute(&format!("ALTER ROLE {} LOGIN", self.role))
            .await
            .unwrap();
    }

    async fn disconnect_runtime_role(&self) {
        // Commit the login refusal before enumerating sessions. A connection
        // admitted between enumeration and an uncommitted NOLOGIN otherwise
        // survives the intended outage and lets the worker keep polling.
        self.admin
            .batch_execute(&format!("ALTER ROLE {} NOLOGIN", self.role))
            .await
            .unwrap();
        self.admin
            .query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename=$1",
                &[&self.role],
            )
            .await
            .unwrap();
    }

    async fn stop(self) {
        self.issuer.stop().await;
        self.admin
            .batch_execute(&format!(
                "DROP SCHEMA IF EXISTS {} CASCADE; DROP ROLE {}",
                self.namespace, self.role
            ))
            .await
            .unwrap();
    }
}

fn changes(applied: &deployment::Applied) -> Vec<(String, String)> {
    applied
        .workflows
        .iter()
        .map(|change| (change.workflow.clone(), change.change.as_str().to_owned()))
        .collect()
}

fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(flow, change)| ((*flow).to_owned(), (*change).to_owned()))
        .collect()
}

async fn start_run(
    http: &reqwest::Client,
    origin: &str,
    credential: &str,
    key: &str,
    flow: &str,
    input: Value,
) -> (u16, Value) {
    let contract: Value = http
        .get(format!("{origin}/v1/workflows/{flow}"))
        .bearer_auth(credential)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let revision = contract["workflowRevision"]
        .as_str()
        .unwrap_or("sha256:0000000000000000000000000000000000000000000000000000000000000000");
    let response = http
        .post(format!("{origin}/v1/runs"))
        .bearer_auth(credential)
        .header("Idempotency-Key", key)
        .json(&json!({"workflow": flow, "workflowRevision":revision, "input": input}))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap())
}

async fn list_flows(http: &reqwest::Client, origin: &str, credential: &str) -> Vec<String> {
    let listed: Value = http
        .get(format!("{origin}/v1/runs?limit=10"))
        .bearer_auth(credential)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut workflows: Vec<String> = listed["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| run["workflow"].as_str().unwrap().to_owned())
        .collect();
    workflows.sort();
    workflows
}

/// Build the same activated state shared by HTTP and its durable worker.
async fn runtime_http_state(
    runtime: &Arc<RuntimeConfig>,
    workflows: &Arc<deployment::Workflows>,
) -> HttpState {
    let store = deployment::open(runtime, false).await.unwrap();
    store_http_state(store, runtime, workflows).await
}

/// The HTTP state over a store the test already opened, which owns the
/// service audit file.
async fn store_http_state(
    store: Arc<registry_coordinator::store::Store>,
    runtime: &Arc<RuntimeConfig>,
    workflows: &Arc<deployment::Workflows>,
) -> HttpState {
    let authenticator = Arc::new(
        deployment::config(runtime)
            .unwrap()
            .authenticator(&runtime.secret_providers, runtime.development.as_ref())
            .await
            .unwrap(),
    );
    HttpState {
        recovery_only: false,
        store,
        runtime: runtime.clone(),
        workflows: workflows.clone(),
        authenticator,
        adapters: Arc::new(HttpAdapters::new(runtime).unwrap()),
    }
}

/// Serve one runtime file's router in process, as its service would.
async fn serve_runtime(
    runtime: &Arc<RuntimeConfig>,
    workflows: &Arc<deployment::Workflows>,
) -> (String, tokio::task::JoinHandle<()>) {
    serve_fixture(runtime_http_state(runtime, workflows).await).await
}

/// Keep the status read pending after the request is journaled. Dropping the
/// router future must write the unfinished response under the same correlation.
async fn interrupt_status(
    f: &mut TwoFlowFixture,
    router: axum::Router,
    request: axum::http::Request<axum::body::Body>,
    audit: &std::path::Path,
) {
    use std::time::Duration;
    use tower::ServiceExt;

    let lock = f.admin.transaction().await.unwrap();
    lock.batch_execute(&format!(
        "LOCK TABLE {}.runs IN ACCESS EXCLUSIVE MODE",
        f.namespace
    ))
    .await
    .unwrap();
    let lines = || fs::read_to_string(audit).unwrap().matches('\n').count();
    let before = lines();
    let wait_for = |count| async move {
        while lines() < count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            _ = router.oneshot(request) => panic!("status answered while the run was locked"),
            () = wait_for(before + 1) => {}
        }
        wait_for(before + 2).await;
    })
    .await
    .expect("missing status request or unfinished response");
    lock.rollback().await.unwrap();
}

#[tokio::test]
async fn checkout_requires_a_current_owner_and_wait_without_spending_observations() {
    use registry_coordinator::protocol::{
        AdapterSet, CallOutcome, CallRequest, CompletionObservation, Operation,
    };
    use registry_payment_client::{CollectionAccepted, CollectionCheckout};
    use registry_platform_httpsec::TraceContext;

    struct Payments {
        digest: String,
        accepted: Value,
        reads: std::sync::Mutex<Vec<Option<String>>>,
    }

    #[async_trait::async_trait]
    impl AdapterSet for Payments {
        fn binding_digest(&self) -> &str {
            &self.digest
        }
        async fn call(&self, request: &CallRequest) -> CallOutcome {
            assert_eq!(request.operation, Operation::RequestCollection);
            CallOutcome::Success(self.accepted.clone())
        }
        async fn observe_completion(
            &self,
            _: &CallRequest,
            _: &Value,
            _: &registry_coordinator::definition::CompletionDefinition,
        ) -> CompletionObservation {
            CompletionObservation::Pending { retry_after: None }
        }
        async fn collection_checkout(
            &self,
            connection: &str,
            accepted: &CollectionAccepted,
            origin: &url::Url,
            trace: Option<&TraceContext>,
        ) -> registry_coordinator::Result<CollectionCheckout> {
            assert_eq!(connection, "licence-fees");
            assert_eq!(origin.as_str(), "http://127.0.0.1:8099/");
            assert_eq!(serde_json::to_value(accepted).unwrap(), self.accepted);
            self.reads
                .lock()
                .unwrap()
                .push(trace.map(|t| t.trace_id.to_string()));
            Ok(CollectionCheckout {
                bill_id: accepted.bill_id,
                bill_version: accepted.bill_version,
                collection_id: accepted.collection_id,
                destination: Some(format!("{origin}pay/{}", Uuid::new_v4())),
            })
        }
    }

    let mut f = TwoFlowFixture::start().await;
    let flow = "payment-collections";
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/payment-collections");
    let pin = f.pin(&project, flow);
    let example = yaml_value(
        include_str!("../../../products/coordinator/examples/payment-collections/runtime.yaml"),
        registry_coordinator::runtime::API_VERSION,
        registry_coordinator::runtime::KIND,
    )
    .unwrap();
    f.doc["connections"] = example["connections"].clone();
    let payment = &mut f.doc["connections"]["licence-fees"];
    payment["checkoutBaseUrl"] = json!("http://127.0.0.1:8099");
    payment["authorization"]["signingKeyRef"] = json!("secret:file/reader-jwk");
    let (_, runtime, workflows) = f.runtime("payment.yaml", json!([pin]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let bill = Uuid::new_v4();
    let payments = Arc::new(Payments {
        digest: runtime
            .binding_digest_for(&workflows.get(flow).unwrap().definition.workflow)
            .unwrap(),
        accepted: json!({"collectionId":Uuid::new_v4(),"billId":bill,"billVersion":1,
            "bindingRevision":format!("sha256:{}", "a".repeat(64)), "simulation":true}),
        reads: Default::default(),
    });
    let mut state = runtime_http_state(&runtime, &workflows).await;
    state.adapters = payments.clone();
    let (origin, server) = serve_fixture(state.clone()).await;
    let http = registry_platform_httputil::reqwest_client();
    let owner = f.token("producer-wide", "owner-wide", "coordinator:start");
    let (code, admitted) = start_run(
        &http,
        &origin,
        &owner,
        "payment",
        flow,
        json!({"billId":bill,"billVersion":1}),
    )
    .await;
    assert_eq!(code, 200);
    let run = Uuid::parse_str(admitted["runId"].as_str().unwrap()).unwrap();
    let worker = registry_coordinator::worker::Worker::new(state.store.clone(), payments.clone());
    for _ in 0..5 {
        if !worker.tick().await.unwrap() {
            break;
        }
    }
    let checkout = |base: &str, version: u64| {
        http.post(format!("{base}/v1/runs/{run}/collection-checkout"))
            .bearer_auth(&owner)
            .json(&json!({"billId":bill,"billVersion":version}))
    };
    let wait = async || -> Value {
        f.admin
            .query_one(
                &format!(
                    "SELECT jsonb_build_object(
                         'timeout', w.timeout_at, 'observations', w.observations,
                         'notBefore', w.not_before, 'recheck', w.recheck_at,
                         'state', j.state, 'nextAttempt', j.next_attempt_at)
                     FROM {0}.completion_waits w JOIN {0}.jobs j USING (run_id, step)
                     WHERE w.run_id=$1 AND w.step='await-collection'",
                    f.namespace
                ),
                &[&run],
            )
            .await
            .unwrap()
            .get(0)
    };
    let before = wait().await;
    assert_eq!(before["state"], "pending");
    assert!(before["nextAttempt"].is_string());
    let first = checkout(&origin, 1)
        .header(
            "traceparent",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(first.headers()["cache-control"], "no-store");
    assert_eq!(checkout(&origin, 1).send().await.unwrap().status(), 200);
    assert_eq!(wait().await, before);
    assert_eq!(checkout(&origin, 2).send().await.unwrap().status(), 404);
    for (mode, expected) in [
        ("recovery", 409),
        ("revoked", 403),
        ("disabled", 404),
        ("changed", 404),
    ] {
        let mut restricted = state.clone();
        let mut config = runtime.as_ref().clone();
        if mode == "recovery" {
            restricted.recovery_only = true;
        } else if mode == "revoked" {
            config
                .deployment
                .as_mut()
                .unwrap()
                .workflows
                .values_mut()
                .next()
                .unwrap()
                .starting_profiles
                .clear();
            restricted.authenticator = Arc::new(
                deployment::config(&config)
                    .unwrap()
                    .authenticator(&config.secret_providers, config.development.as_ref())
                    .await
                    .unwrap(),
            );
        } else {
            let registry_coordinator::runtime::ConnectionConfig::Payments(payment) =
                config.connections.get_mut("licence-fees").unwrap()
            else {
                unreachable!()
            };
            payment.checkout_base_url =
                (mode == "changed").then(|| "http://127.0.0.1:8098".parse().unwrap());
        }
        restricted.runtime = Arc::new(config);
        let (base, task) = serve_fixture(restricted).await;
        assert_eq!(
            checkout(&base, 1).send().await.unwrap().status().as_u16(),
            expected,
            "{mode}"
        );
        task.abort();
    }
    for change in [
        "UPDATE ns.control SET restore_hold=true WHERE id",
        "UPDATE ns.control SET restore_hold=false WHERE id; UPDATE ns.runs SET cancel_requested=true",
        "UPDATE ns.runs SET cancel_requested=false; UPDATE ns.completion_waits SET started_at=now()-interval '2 hours',timeout_at=now()-interval '1 hour'",
    ] {
        f.admin.batch_execute(&change.replace("ns.", &format!("{}.", f.namespace))).await.unwrap();
        assert_eq!(checkout(&origin, 1).send().await.unwrap().status(), 404, "{change}");
    }
    assert_eq!(
        *payments.reads.lock().unwrap(),
        [Some("0123456789abcdef0123456789abcdef".to_owned()), None]
    );
    server.abort();
    f.stop().await;
}

#[tokio::test]
async fn ordinary_start_refuses_raw_party_headers_before_workflow_authorization() {
    for configured in [false, true] {
        let mut f = TwoFlowFixture::start().await;
        if configured {
            f.configure_call_context();
        }
        let delayed = f.pin(&f.delayed_project, "delayed");
        let governed = f.pin(&TwoFlowFixture::governed_project(), "governed");
        let (_, runtime, workflows) = f.runtime("ordinary.yaml", json!([delayed, governed]));
        let migration = deployment::open_ctl(&runtime, true).await.unwrap();
        deployment::apply(&migration, &runtime, &workflows, &[], None)
            .await
            .unwrap();
        let state = runtime_http_state(&runtime, &workflows).await;
        let (origin, server) = serve_fixture(state.clone()).await;
        // Keep the delayed grant but make its package unavailable.
        let (_, _, governed_only) = f.runtime("governed-only.yaml", json!([governed]));
        let (limited, limited_server) = serve_fixture(HttpState {
            workflows: governed_only,
            ..state
        })
        .await;
        let http = registry_platform_httputil::reqwest_client();
        let bearer = f.token("producer-a", "owner-a", "coordinator:start");
        let other = f.token("producer-b", "owner-b", "coordinator:start");
        let body = json!({
            "workflow": DELAYED,
            "workflowRevision": workflows.get(DELAYED).unwrap().definition.digest,
            "input": {
                "applicationId": "00000000-0000-4000-8000-000000000021",
                "sendAfter": (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339()
            }
        });
        let start_at = |origin: &str, body: &Value| {
            http.post(format!("{origin}/v1/runs"))
                .header("Idempotency-Key", "ordinary-start")
                .json(body)
        };
        let start = || start_at(&origin, &body);
        let refuse = async |request: reqwest::RequestBuilder, status: u16, code: &str| {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), status, "{code}, configured={configured}");
            assert_eq!(response.json::<Value>().await.unwrap()["code"], code);
        };
        let audit = f.root_path.join("audit.jsonl");
        let before = fs::metadata(&audit).unwrap().len();
        let party = || start().header(ACTING_FOR_HEADER, "party");
        refuse(party(), 401, "authentication.refused").await;
        // Producer B may start the governed workflow only.
        refuse(start().bearer_auth(&other), 403, "operation.not-authorized").await;
        // Check revisions for both party sources without packaging or activating them.
        let path = f.delayed_project.join("workflow.yaml");
        let mut project = yaml_value(
            &fs::read_to_string(&path).unwrap(),
            registry_coordinator::authoring::API_VERSION,
            registry_coordinator::authoring::KIND,
        )
        .unwrap();
        let mut target = body.clone();
        for source in [
            None,
            Some(json!({"type":"starter","party":{"input":"/applicationId"}})),
            Some(json!({"type":"context"})),
        ] {
            if let Some(source) = source {
                project["workflow"]["actingFor"] = source;
                project["workflow"]["bindings"]["read-application"]["as"] = json!("party");
                fs::write(&path, project.to_string()).unwrap();
                let definition =
                    registry_coordinator::definition::Definition::load(&f.delayed_project).unwrap();
                target["workflowRevision"] = json!(definition.digest);
            }
            let unavailable = || start_at(&limited, &target).bearer_auth(&bearer);
            refuse(unavailable(), 404, "workflow.not-served").await;
            for header in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
                let raw = || unavailable().header(header, "party");
                refuse(raw(), 403, "acting-for.unsupported").await;
                if configured {
                    refuse(
                        raw().header(TXN_TOKEN_HEADER, "invalid"),
                        400,
                        "call-context.invalid",
                    )
                    .await;
                }
            }
        }
        for header in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
            refuse(
                start().bearer_auth(&other).header(header, "party"),
                403,
                "acting-for.unsupported",
            )
            .await;
            for values in [&["party"][..], &[""], &["party", "party"]] {
                let mut request = start().bearer_auth(&bearer);
                for value in values {
                    request = request.header(header, *value);
                }
                refuse(request, 403, "acting-for.unsupported").await;
            }
        }
        let invalid = party()
            .bearer_auth(&bearer)
            .header(TXN_TOKEN_HEADER, "invalid");
        if configured {
            refuse(invalid, 400, "call-context.invalid").await;
        } else {
            refuse(invalid, 403, "acting-for.unsupported").await;
        }
        assert_eq!(fs::metadata(&audit).unwrap().len(), before);
        assert!(f.run_rows(DELAYED).await["runs"].is_null());

        // Removing the header lets the same request and key start a run.
        let response = start().bearer_auth(&bearer).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert!(response.json::<Value>().await.unwrap()["runId"].is_string());
        limited_server.abort();
        server.abort();
        drop(migration);
        f.stop().await;
    }
}

#[tokio::test]
async fn call_context_on_request_phase_only() {
    use axum::{body::Body, http::Request};
    use registry_platform_audit::{
        derive_acting_for_reference, derive_client_pseudonym, derive_principal_pseudonym,
        AuditProfile,
    };
    use registry_platform_oidc::call_context::{
        ActingForContext, CallContextCall, CallContextFunction, CallContextPerson,
        CallContextService, CallContextSigningInput,
    };
    use tower::ServiceExt;

    let mut f = TwoFlowFixture::start().await;
    let signer = f.configure_call_context();
    let delayed = f.pin(&f.delayed_project, "context-delayed");
    let (_, runtime, workflows) = f.runtime("context.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let router = http::router(runtime_http_state(&runtime, &workflows).await);
    let audit = f.root_path.join("audit.jsonl");
    let before = fs::read_to_string(&audit).unwrap().len();
    let bearer = f.token("producer-a", "owner-a", "coordinator:start");
    let person = CallContextPerson {
        sign_in_issuer: "https://login.example.test".into(),
        subject: "page-user".into(),
        sign_in: "staff".into(),
    };
    let function = CallContextFunction {
        function: "follow-up".into(),
        service: "portal".into(),
        declaration_digest: format!("sha256:{}", "a".repeat(64)),
    };
    let page = |acting_for| CallContextSigningInput {
        call_id: "0123456789abcdef0123456789abcdef".into(),
        audience: "urn:coordinator:test".into(),
        call: CallContextCall::PersonFunction {
            person: person.clone(),
            function: function.clone(),
            service_role: Some("starter".into()),
            acting_for,
        },
    };
    let start = page(None);
    let signed = signer.sign(&start, &bearer, 60).await.unwrap();
    let mut other = page(None);
    other.audience = "urn:coordinator:other".into();
    let wrong_audience = signer.sign(&other, &bearer, 60).await.unwrap();
    let other_bearer = f.token("producer-a", "shared-subject", "coordinator:start");
    let wrong_hash = signer.sign(&start, &other_bearer, 60).await.unwrap();
    // Keep the 60-second lifetime, with expiry beyond the 30-second leeway.
    let now = signed.issued_at();
    let expired = signer
        .sign_at(&start, &bearer, now - 120, now - 60)
        .await
        .unwrap();
    let party = ActingForContext {
        register: "urn:register".into(),
        party: Uuid::new_v4().to_string(),
    };
    let with_party = signer
        .sign(&page(Some(party.clone())), &bearer, 60)
        .await
        .unwrap();
    let issuer = f.issuer.issuer();
    let assert_redacted = |text: &str| {
        for raw in [
            &issuer,
            "owner-a",
            "producer-a",
            &person.sign_in_issuer,
            &person.subject,
            "source-client",
            &party.party,
            &bearer,
            &other_bearer,
            &other.audience,
            signed.as_str(),
            wrong_audience.as_str(),
            wrong_hash.as_str(),
            expired.as_str(),
            with_party.as_str(),
        ] {
            assert!(!text.contains(raw), "raw identity or credential disclosed");
        }
    };
    let send = async |request: Request<Body>, status: u16| {
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status);
        assert!(!response.headers().contains_key(TXN_TOKEN_HEADER));
        let bytes = axum::body::to_bytes(response.into_body(), 131_072)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_redacted(&body.to_string());
        assert!(body.get("callContext").is_none());
        body
    };
    let body = json!({
        "workflow": DELAYED,
        "workflowRevision": workflows.get(DELAYED).unwrap().definition.digest,
        "input": {
            "applicationId": "00000000-0000-4000-8000-000000000021",
            "sendAfter": (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339()
        }
    });
    let start_request = |token: &str| {
        Request::post("/v1/runs")
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("idempotency-key", "signed-start")
            .header(TXN_TOKEN_HEADER, token)
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    // Neither an invalid context nor a raw header matching the signed party
    // may start a run or recover one admitted under the same key.
    let refuse_starts = async || {
        for token in [&wrong_audience, &wrong_hash, &expired] {
            let refused = send(start_request(token.as_str()), 400).await;
            assert!(refused["code"] == "call-context.invalid");
            assert!(refused.get("runId").is_none());
            assert!(refused.get("failedCheck").is_none());
        }
        for header in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
            let mut request = start_request(with_party.as_str());
            request
                .headers_mut()
                .insert(header, party.party.parse().unwrap());
            let refused = send(request, 403).await;
            assert_eq!(refused["code"], "acting-for.unsupported");
            assert!(refused.get("runId").is_none());
        }
    };
    refuse_starts().await;
    assert_eq!(fs::read_to_string(&audit).unwrap().len(), before);
    assert!(f.run_rows(DELAYED).await == json!({"runs": null, "jobs": null}));

    // This workflow has no actingFor. The selection cannot change run identity.
    let admitted = send(start_request(with_party.as_str()), 200).await;
    let after_start = fs::read_to_string(&audit).unwrap().len();
    let run = admitted["runId"].as_str().unwrap();
    let admitted_rows = f.run_rows(DELAYED).await;
    refuse_starts().await;
    assert_eq!(fs::read_to_string(&audit).unwrap().len(), after_start);
    assert!(f.run_rows(DELAYED).await == admitted_rows);
    let replay = send(start_request(signed.as_str()), 200).await;
    assert!(replay["runId"] == run);
    let after_replay = fs::read_to_string(&audit).unwrap().len();

    let status = || {
        Request::get(format!("/v1/runs/{run}")).header("authorization", format!("Bearer {bearer}"))
    };
    let unsigned = send(status().body(Body::empty()).unwrap(), 200).await;
    assert!(unsigned["runId"] == run);

    // Either raw header or an invalid context blocks the read.
    let after_status = fs::read_to_string(&audit).unwrap().len();
    for header in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
        let request = status()
            .header(header, party.party.as_str())
            .body(Body::empty())
            .unwrap();
        assert!(send(request, 403).await["code"] == "acting-for.unsupported");
    }
    let with_context = |token: &str| {
        status()
            .header(TXN_TOKEN_HEADER, token)
            .body(Body::empty())
            .unwrap()
    };
    assert!(send(with_context(wrong_hash.as_str()), 400).await["code"] == "call-context.invalid");
    assert_eq!(fs::read_to_string(&audit).unwrap().len(), after_status);
    assert!(send(with_context(with_party.as_str()), 200).await == unsigned);

    let machine = CallContextSigningInput {
        call_id: "fedcba9876543210fedcba9876543210".into(),
        audience: start.audience.clone(),
        call: CallContextCall::ServiceFunction {
            service: CallContextService::Machine {
                client: "source-client".into(),
                caller_role: Some("reader".into()),
            },
            function: function.clone(),
            service_role: Some("starter".into()),
        },
    };
    let reading = signer.sign(&machine, &bearer, 60).await.unwrap();
    let request = with_context(reading.as_str());
    interrupt_status(&mut f, router, request, &audit).await;

    let hasher = AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
        fs::read(f.root_path.join("audit-key")).unwrap(),
    ))
    .unwrap()
    .key_hasher();
    let rows = f.run_rows(DELAYED).await;
    let owner = rows["runs"][0]["owner_hash"].as_str().unwrap();
    let actor_ref = hasher
        .audit_reference_hash("actor-v1", "two-flow-test", owner)
        .unwrap();
    let run_ref = hasher
        .audit_reference_hash("run-v1", "two-flow-test", run)
        .unwrap();
    let journal = fs::read_to_string(&audit).unwrap();
    drop(migration);
    f.stop().await;

    let delta = &journal[before..];
    assert_redacted(delta);
    assert!(!delta.contains(reading.as_str()));
    let start_records = &journal[before..after_start];
    assert_eq!(start_records.lines().count(), 4, "admit and status pairs");
    assert_eq!(
        start_records.matches("\"callContext\"").count(),
        1,
        "one context per signed start"
    );
    assert_eq!(start_records.matches(&start.call_id).count(), 1);
    assert!(!journal[after_replay..after_status].contains("\"callContext\""));
    let entries: Vec<Value> = delta
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(entries.len(), 14);
    let principal =
        derive_principal_pseudonym(&hasher, &person.sign_in_issuer, &person.subject).unwrap();
    let page_context = json!({
        "callerKind": "person", "via": "page", "callId": start.call_id,
        "function": function.function, "declarationDigest": function.declaration_digest,
        "signIn": person.sign_in, "serviceRole": "starter",
        "principalPseudonym": principal,
    });
    let mut party_context = page_context.clone();
    party_context["actingForRegister"] = json!(party.register);
    party_context["actingForReference"] =
        json!(derive_acting_for_reference(&hasher, &party.register, &party.party).unwrap());
    let machine_context = json!({
        "callerKind": "service", "via": "machine", "callId": machine.call_id,
        "function": function.function, "declarationDigest": function.declaration_digest,
        "callerRole": "reader", "serviceRole": "starter",
        "clientPseudonym": derive_client_pseudonym(&hasher, "source-client").unwrap(),
    });
    let expected = [
        ("admit", None, Some(party_context.clone()), "accepted"),
        ("status", Some(&run_ref), None, "accepted"),
        ("admit", None, Some(page_context), "accepted"),
        ("status", Some(&run_ref), None, "accepted"),
        ("status", Some(&run_ref), None, "accepted"),
        ("status", Some(&run_ref), Some(party_context), "accepted"),
        ("status", Some(&run_ref), Some(machine_context), "unknown"),
    ];
    let mut correlations = std::collections::BTreeSet::new();
    for (pair, (action, run, context, outcome)) in entries.chunks_exact(2).zip(expected) {
        assert!(pair.iter().all(|entry| entry["schema"] == AUDIT_SCHEMA));
        assert!(pair[0]["phase"] == "request" && pair[1]["phase"] == "response");
        assert!(correlations.insert(pair[0]["correlation"].as_str().unwrap()));
        assert!(pair[0]["correlation"] == pair[1]["correlation"]);
        assert!(
            pair[1]["record"] == json!({"action": action, "outcome": outcome}),
            "response or unfinished record changed for {action}"
        );
        let mut request = json!({"action": action, "actorRef": actor_ref, "runRef": run});
        if let Some(context) = context {
            request["callContext"] = context;
        }
        assert!(
            pair[0]["record"] == request,
            "wrong request audit for {action}"
        );
    }
    assert_eq!(delta.matches(&machine.call_id).count(), 1);
}

#[tokio::test]
async fn retried_start_with_another_pair_is_an_idempotency_mismatch() {
    use axum::{body::Body, http::Request};
    use registry_platform_oidc::call_context::{
        ActingForContext, CallContextCall, CallContextFunction, CallContextPerson,
        CallContextService, CallContextSigningInput,
    };
    use tower::ServiceExt;
    use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};

    let mut f = TwoFlowFixture::start().await;
    let signer = f.configure_call_context();
    let path = f.delayed_project.join("workflow.yaml");
    let mut project = yaml_value(
        &fs::read_to_string(&path).unwrap(),
        registry_coordinator::authoring::API_VERSION,
        registry_coordinator::authoring::KIND,
    )
    .unwrap();
    project["workflow"]["actingFor"] = json!({"type":"context"});
    project["workflow"]["bindings"]["read-application"]["as"] = json!("party");
    fs::write(path, project.to_string()).unwrap();
    let delayed = f.pin(&f.delayed_project, "context-read");

    let register = &mut f.doc["connections"]["applications"];
    let resource = register["authorization"]["resource"]
        .as_str()
        .unwrap()
        .to_owned();
    let issuer = TestAuthorizationServer::builder()
        .client(
            TestClient::new(register["authorization"]["clientId"].as_str().unwrap())
                .with_public_jwk(registry_platform_testing::fixtures::ed25519_pair().1)
                .with_actor_kind(registry_platform_testing::TestActorKind::Service)
                .with_resource(&resource),
        )
        .start()
        .await;
    let breg = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&breg)
        .await;
    register["baseUrl"] = json!(breg.uri());
    register["authorization"]["tokenEndpoint"] = json!(issuer.token_endpoint());
    register["authorization"]["clientAssertionAudience"] = json!(issuer.issuer());
    let (_, runtime, workflows) = f.runtime("context-read.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    drop(migration);

    let router = http::router(runtime_http_state(&runtime, &workflows).await);
    let send = async |request: Request<Body>, status: u16| {
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status);
        let bytes = axum::body::to_bytes(response.into_body(), 131_072)
            .await
            .unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    let bearer = f.token("producer-a", "owner-a", "coordinator:start");
    let application = Uuid::new_v4();
    let body = json!({
        "workflow": DELAYED,
        "workflowRevision": workflows.get(DELAYED).unwrap().definition.digest,
        "input": {
            "applicationId": application,
            "sendAfter": (Utc::now() - chrono::Duration::minutes(1)).to_rfc3339()
        }
    });
    let function = CallContextFunction {
        function: "follow-up".into(),
        service: "portal".into(),
        declaration_digest: format!("sha256:{}", "a".repeat(64)),
    };
    let call_id = Uuid::new_v4().simple().to_string();
    let start = async |call: CallContextCall, status: u16| {
        let context = CallContextSigningInput {
            call_id: call_id.clone(),
            audience: "urn:coordinator:test".into(),
            call,
        };
        let signed = signer.sign(&context, &bearer, 60).await.unwrap();
        let request = Request::post("/v1/runs")
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("idempotency-key", "context-read")
            .header(TXN_TOKEN_HEADER, signed.as_str())
            .body(Body::from(body.to_string()))
            .unwrap();
        send(request, status).await
    };
    let page = |subject: &str, party: Uuid| CallContextCall::PersonFunction {
        person: CallContextPerson {
            sign_in_issuer: "https://login.example.test".into(),
            subject: subject.into(),
            sign_in: "staff".into(),
        },
        function: function.clone(),
        service_role: Some("starter".into()),
        acting_for: Some(ActingForContext {
            register: resource.clone(),
            party: party.to_string(),
        }),
    };

    // A valid signed non-person service context carries no person or party and
    // cannot start a context acting-for workflow or reserve its idempotency key.
    let machine = CallContextCall::ServiceFunction {
        service: CallContextService::Machine {
            client: "source-client".into(),
            caller_role: Some("reader".into()),
        },
        function: function.clone(),
        service_role: Some("starter".into()),
    };
    let refused = start(machine, 400).await;
    assert_eq!(refused["code"], "call-context.required");
    assert!(refused.get("runId").is_none());
    assert!(f.run_rows(DELAYED).await == json!({"runs": null, "jobs": null}));

    let subject = "shared-subject";
    let party = Uuid::new_v4();
    let admitted = start(page(subject, party), 200).await;
    let run = admitted["runId"].as_str().unwrap();
    assert!(start(page(subject, party), 200).await["runId"] == run);
    for (actor, selected) in [("other-person", party), (subject, Uuid::new_v4())] {
        let refused = start(page(actor, selected), 409).await;
        assert!(refused["code"] == "idempotency.key-reused");
        assert!(refused.get("runId").is_none());
    }
    assert_eq!(
        f.run_rows(DELAYED).await["runs"].as_array().unwrap().len(),
        1
    );

    // The bearer owns the run even when the signed person can also start this workflow.
    let status = |token: &str| {
        Request::get(format!("/v1/runs/{run}"))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    assert!(send(status(&bearer), 200).await["runId"] == run);
    let person = f.token("producer-a", subject, "coordinator:start");
    assert!(send(status(&person), 404).await["code"] == "run.not-visible");
    drop(router);

    // The worker must recover the original pair from the sealed run.
    let store = deployment::open(&runtime, false).await.unwrap();
    let adapters = Arc::new(HttpAdapters::new(&runtime).unwrap());
    let worker = registry_coordinator::worker::Worker::new(store, adapters);
    assert!(worker.tick().await.expect("advance the due timer"));
    assert!(worker.tick().await.expect("dispatch the party read"));
    let requests = breg.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let read = &requests[0];
    assert!(read.url.path() == format!("/v1/records/applications/{application}"));
    assert!(read.headers[ACTING_FOR_ACTOR_HEADER] == subject);
    assert!(read.headers[ACTING_FOR_HEADER] == party.to_string());
    assert!(read.headers["registry-run-id"] == run);
    assert!(!read.headers.contains_key(TXN_TOKEN_HEADER));
    drop(worker);
    issuer.stop().await;
    f.stop().await;
}

/// A listed client's token for a subject its policy does not list is refused
/// at `POST /v1/runs` like a scope mismatch, and no run is created. Operator
/// policies are pinned the same way.
#[tokio::test]
async fn a_listed_client_token_for_an_unlisted_subject_is_refused_at_start_and_creates_no_run() {
    let f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "subject-pinned-delayed");
    let (_, runtime, workflows) = f.runtime("subject-pinned.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();
    let listed = f.token("producer-a", "owner-a", "coordinator:start");
    let contract: Value = http
        .get(format!("{origin}/v1/workflows/{DELAYED}"))
        .bearer_auth(&listed)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let revision = contract["workflowRevision"].as_str().unwrap().to_owned();
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000011","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()});
    let start = |credential: String, key: &'static str| {
        http.post(format!("{origin}/v1/runs"))
            .bearer_auth(credential)
            .header("Idempotency-Key", key)
            .json(&json!({"workflow": DELAYED, "workflowRevision": revision, "input": input}))
            .send()
    };

    // A person's subject, and a subject another policy lists, are both
    // refused for this client before any run exists.
    for subject in ["a-person", "owner-b"] {
        let response = start(
            f.token("producer-a", subject, "coordinator:start"),
            "pinned",
        )
        .await
        .unwrap();
        assert_eq!(response.status(), 403, "{subject}");
        assert!(response.headers().get("www-authenticate").is_none());
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "operation.not-authorized",
            "{subject}"
        );
    }
    assert!(f.run_rows(DELAYED).await["runs"].is_null());

    // The same request under the listed subject creates exactly one run.
    let response = start(listed, "pinned").await.unwrap();
    assert_eq!(response.status(), 200);
    let run = response.json::<Value>().await.unwrap()["runId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        f.run_rows(DELAYED).await["runs"].as_array().unwrap().len(),
        1
    );

    // An operator policy admits only its named operators.
    for (subject, expected) in [("a-person", 403), ("owner-a", 403), ("operator", 200)] {
        let response = http
            .get(format!("{origin}/v1/runs/{run}"))
            .bearer_auth(f.token("operator", subject, "coordinator:operate"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{subject}");
        if expected == 403 {
            assert_eq!(
                response.json::<Value>().await.unwrap()["code"],
                "operation.not-authorized",
                "{subject}"
            );
        }
    }
    server.abort();
    drop(migration);
    f.stop().await;
}

/// Admission binds the caller, not the start input. Two admitted callers may
/// start runs naming the same application: deciding whether a caller may act
/// for that application stays with the trusted backend that calls the
/// Coordinator, and each destination checks the Coordinator's own service.
#[tokio::test]
async fn start_input_is_not_bound_to_the_caller_subject() {
    let f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "unbound-input-delayed");
    let (_, runtime, workflows) = f.runtime("unbound-input.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000021","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()});
    let mut runs = Vec::new();
    for (client, subject) in [("producer-a", "owner-a"), ("producer-wide", "owner-wide")] {
        let credential = f.token(client, subject, "coordinator:start");
        let (status, admitted) = start_run(
            &http,
            &origin,
            &credential,
            "same-application",
            DELAYED,
            input.clone(),
        )
        .await;
        assert_eq!(status, 200, "{client}: {admitted}");
        runs.push(admitted["runId"].as_str().unwrap().to_owned());
    }
    assert_ne!(runs[0], runs[1]);
    assert_eq!(
        f.run_rows(DELAYED).await["runs"].as_array().unwrap().len(),
        2
    );
    server.abort();
    drop(migration);
    f.stop().await;
}

#[tokio::test]
async fn clients_sharing_a_subject_keep_distinct_run_ownership_and_admission_keys() {
    let mut f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "client-owned-delayed");
    let (_, runtime, workflows) = f.runtime("client-owned.yaml", json!([delayed.clone()]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let state = runtime_http_state(&runtime, &workflows).await;
    let store = Arc::clone(&state.store);
    let (origin, server) = serve_fixture(state).await;
    let http = registry_platform_httputil::reqwest_client();
    let first = f.token("producer-a", "shared-subject", "coordinator:start");
    let second = f.token("producer-wide", "shared-subject", "coordinator:start");
    let operator = f.token("operator", "operator", "coordinator:operate");
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()});
    let (status, admitted) =
        start_run(&http, &origin, &first, "shared-key", DELAYED, input.clone()).await;
    assert_eq!(status, 200, "{admitted}");
    let first_run = admitted["runId"].as_str().unwrap().to_owned();
    let audit = f.root_path.join("audit.jsonl");
    assert_status_audit(&http, &origin, &second, &first_run, &audit, 404, "unknown").await;
    for (method, suffix) in [
        (reqwest::Method::GET, "/inspect"),
        (reqwest::Method::GET, "/history"),
        (reqwest::Method::POST, "/retry-same"),
        (reqwest::Method::POST, "/cancel"),
        (reqwest::Method::POST, "/reconcile"),
    ] {
        let mut request = http
            .request(
                method.clone(),
                format!("{origin}/v1/runs/{first_run}{suffix}"),
            )
            .bearer_auth(&second);
        if method == reqwest::Method::POST {
            request = request.json(&json!({"reasonCode":"incident"}));
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 403, "{method} {suffix}");
    }
    assert!(list_flows(&http, &origin, &second).await.is_empty());

    // Identical subject, workflow, command and key still identify separate work
    // for two independently configured clients. Each can recover its own run.
    let (status, admitted) = start_run(
        &http,
        &origin,
        &second,
        "shared-key",
        DELAYED,
        input.clone(),
    )
    .await;
    assert_eq!(status, 200, "{admitted}");
    let second_run = admitted["runId"].as_str().unwrap().to_owned();
    assert_ne!(first_run, second_run);

    // Reload with different profile IDs. The same verified client identities
    // retain their own durable rows, audit identities and idempotency keys.
    let rows = f.run_rows(DELAYED).await;
    let status_record = || {
        let journal = fs::read_to_string(&audit).unwrap();
        let request: Value = serde_json::from_str(journal.lines().rev().nth(1).unwrap()).unwrap();
        assert_eq!(request["schema"], AUDIT_SCHEMA);
        assert_eq!(request["phase"], "request");
        let record = request["record"].clone();
        assert_eq!(record.as_object().unwrap().len(), 3);
        assert_eq!(record["action"], "status");
        assert!(record["actorRef"].is_string());
        assert!(record["runRef"].is_string());
        record
    };
    assert_status_audit(&http, &origin, &first, &first_run, &audit, 200, "accepted").await;
    let before = status_record();
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    f.rename_profile("producer-a", "renamed-producer-a");
    f.rename_profile("operator", "renamed-operator");
    let (_, runtime, workflows) = f.runtime("client-owned-renamed.yaml", json!([delayed]));
    let state = store_http_state(store, &runtime, &workflows).await;
    let (origin, server) = serve_fixture(state).await;
    assert_eq!(f.run_rows(DELAYED).await, rows);
    assert_status_audit(&http, &origin, &first, &first_run, &audit, 200, "accepted").await;
    assert_eq!(status_record(), before);
    for (credential, expected) in [(&first, &first_run), (&second, &second_run)] {
        let (status, recovered) = start_run(
            &http,
            &origin,
            credential,
            "shared-key",
            DELAYED,
            input.clone(),
        )
        .await;
        assert_eq!(status, 200, "{recovered}");
        assert_eq!(recovered["runId"], expected.as_str());
        assert_status_audit(
            &http, &origin, credential, expected, &audit, 200, "accepted",
        )
        .await;
        let listed: Value = http
            .get(format!("{origin}/v1/runs"))
            .bearer_auth(credential)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(listed["runs"].as_array().unwrap().len(), 1);
        assert_eq!(listed["runs"][0]["runId"], expected.as_str());
    }
    assert_status_audit(&http, &origin, &first, &second_run, &audit, 404, "unknown").await;
    assert_eq!(
        list_flows(&http, &origin, &operator).await,
        [DELAYED, DELAYED]
    );
    assert_status_audit(
        &http, &origin, &operator, &first_run, &audit, 200, "accepted",
    )
    .await;

    // Cursor binding uses the same client-specific ownership as row access.
    let (status, _) = start_run(&http, &origin, &first, "another-key", DELAYED, input).await;
    assert_eq!(status, 200);
    let page: Value = http
        .get(format!("{origin}/v1/runs?limit=1"))
        .bearer_auth(&first)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cursor = page["nextCursor"].as_str().unwrap();
    for (credential, expected_status) in [(&first, 200), (&second, 400)] {
        let response = http
            .get(format!("{origin}/v1/runs?limit=1&cursor={cursor}"))
            .bearer_auth(credential)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected_status);
        if expected_status == 400 {
            assert_eq!(
                response.json::<Value>().await.unwrap()["code"],
                "request.invalid"
            );
        }
    }
    server.abort();
    drop(migration);
    f.stop().await;
}

#[tokio::test]
async fn check_now_answers_an_inspector_and_refuses_a_missing_wait_run_or_grant() {
    let mut f = TwoFlowFixture::start().await;
    f.workflow_profiles
        .get_mut(DELAYED)
        .unwrap()
        .2
        .retain(|profile| profile != "operator");
    let delayed = f.pin(&f.delayed_project, "check-now-delayed");
    let (_, runtime, workflows) = f.runtime("check-now.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();
    let producer = f.token("producer-a", "check-producer", "coordinator:start");
    let operator = f.token("operator", "operator", "coordinator:operate");
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()});
    let (status, admitted) =
        start_run(&http, &origin, &producer, "check-key", DELAYED, input).await;
    assert_eq!(status, 200, "{admitted}");
    let run = admitted["runId"].as_str().unwrap().to_owned();
    let run_id: Uuid = run.parse().unwrap();
    let namespace = &f.namespace;
    let step: String = f
        .admin
        .query_one(
            &format!("SELECT step FROM {namespace}.jobs WHERE run_id=$1"),
            &[&run_id],
        )
        .await
        .unwrap()
        .get(0);
    f.admin
        .execute(
            &format!("INSERT INTO {namespace}.completion_waits(run_id,step,wait_key,timeout_at) VALUES ($1,$2,'synthetic-wait-key',clock_timestamp()+interval '1 hour')"),
            &[&run_id, &step],
        )
        .await
        .unwrap();
    let audit = f.root_path.join("audit.jsonl");
    let check = |credential: &str, run: &str, step: &str| {
        http.post(format!("{origin}/v1/runs/{run}/check"))
            .bearer_auth(credential)
            .json(&json!({"step": step}))
            .send()
    };

    let before = fs::read_to_string(&audit).unwrap().lines().count();
    let response = check(&operator, &run, &step).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["runId"], run.as_str());
    assert_eq!(body["step"], step.as_str());
    assert_eq!(body["observations"], 0);
    assert!(body["observationLimit"].as_u64().unwrap() >= 1);
    assert!(body.get("nextObservationAt").is_some(), "{body}");
    let entries = fs::read_to_string(&audit)
        .unwrap()
        .lines()
        .skip(before)
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    // Like every run action, the visibility lookup is audited as a status
    // pair before the Check now pair.
    assert_eq!(entries.len(), 4, "{entries:?}");
    let actions: Vec<_> = entries
        .iter()
        .map(|entry| entry["record"]["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["status", "status", "check-now", "check-now"]);
    let (request, response_entry) = (&entries[2], &entries[3]);
    assert_eq!(request["phase"], "request");
    assert_eq!(response_entry["phase"], "response");
    assert_eq!(request["correlation"], response_entry["correlation"]);
    assert_eq!(response_entry["record"]["outcome"], "accepted");
    assert!(request["record"].get("reasonCode").is_none());
    assert!(request["record"].get("operatorReference").is_none());
    assert!(request["record"].get("reasonRef").is_none());

    let response = check(&operator, &run, "another-step").await.unwrap();
    assert_eq!(response.status(), 409);
    assert_eq!(
        response.headers()["content-type"],
        "application/problem+json"
    );
    let problem: Value = response.json().await.unwrap();
    assert_eq!(problem["code"], "check.not-waiting");
    assert_eq!(
        problem["type"],
        "https://id.registrystack.org/problems/registry-coordinator/check/not-waiting"
    );

    let absent = Uuid::new_v4().to_string();
    let response = check(&operator, &absent, &step).await.unwrap();
    assert_eq!(response.status(), 404);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        "run.not-visible"
    );

    // The start-only producer owns the run but holds no inspect grant.
    let response = check(&producer, &run, &step).await.unwrap();
    assert_eq!(response.status(), 403);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        "operation.not-authorized"
    );

    for invalid in ["", "has space", &"s".repeat(65)] {
        let response = check(&operator, &run, invalid).await.unwrap();
        assert_eq!(response.status(), 400, "{invalid:?}");
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "request.invalid"
        );
    }

    let response = http
        .post(format!("{origin}/v1/runs/{run}/check"))
        .bearer_auth(&operator)
        .json(&json!({"step": step, "reasonCode": "incident"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400, "Check now takes no reason");
    server.abort();
    drop(migration);
    f.stop().await;
}

#[tokio::test]
async fn plan_refuses_missing_and_wrong_product_bindings_before_reporting_installability() {
    let f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "plan-binding-delayed");
    let (_, runtime, workflows) = f.runtime("plan-binding.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    deployment::plan(&migration, &runtime, &workflows, &[])
        .await
        .expect("a plan with its declared binding remains usable");

    let mut wrong_product = runtime.as_ref().clone();
    wrong_product.connections.insert(
        "notices".into(),
        runtime.connections["applications"].clone(),
    );
    let wrong = deployment::plan(&migration, &wrong_product, &workflows, &[])
        .await
        .expect_err("plan must validate the product bound to each logical connection");
    assert_eq!(wrong.code, "workflow-binding");
    assert_eq!(wrong.field.as_deref(), Some("/connections/notices"));

    let mut missing = runtime.as_ref().clone();
    missing.connections.remove("notices");
    let missing = deployment::plan(&migration, &missing, &workflows, &[])
        .await
        .expect_err("plan must validate that every logical connection is configured");
    assert_eq!(missing.code, "workflow-binding");
    assert_eq!(missing.field.as_deref(), Some("/connections/notices"));

    drop(migration);
    f.stop().await;
}

#[tokio::test]
async fn deployment_status_reports_complete_with_outcome_checked() {
    let f = TwoFlowFixture::start().await;
    let pin = f.pin(&f.delayed_project, "delayed");
    let path = f.write_runtime_file("runtime.yaml", &[(DELAYED, &pin)]);
    local_cli(&path, "apply", true);
    let checked = local_cli(&path, "deployment-status", true);
    f.stop().await;

    assert_eq!(checked["status"], "complete");
    assert_eq!(checked["outcome"], "checked");
}

#[tokio::test]
async fn initial_only_apply_refuses_an_activation_since_plan_and_keeps_ordinary_apply() {
    let f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "delayed");
    let (reviewed, _, _) = f.runtime("reviewed.yaml", json!([delayed]));
    let (_, _, concurrent_flows) = f.runtime(
        "concurrent.yaml",
        json!([f.pin(&TwoFlowFixture::governed_project(), "governed")]),
    );
    let concurrent = f.root_path.join("concurrent.yaml");
    let initial = local_cli(&reviewed, "plan", true);
    assert!(initial["active"].is_null());
    assert_eq!(initial["appliesUnattended"], false);
    assert_eq!(
        initial["unattendedReasons"][0]["code"],
        "coordinator.unattended.initial-activation"
    );
    assert_eq!(
        initial["unattendedReasons"][1]["code"],
        "coordinator.unattended.workflow-installed"
    );
    let committed = local_cli(&concurrent, "apply", true);
    assert_eq!(committed["workflowsDigest"], concurrent_flows.digest());
    let refused = local_cli_args(&reviewed, &["apply", "--initial-only"], false);
    assert_eq!(
        refused["diagnostics"][0]["suggestedAction"],
        "Inspect coordinatorctl deployment-status. Initial-only apply requires a database without an activation."
    );
    let checked = local_cli(&concurrent, "deployment-status", true);
    assert_eq!(checked["active"], committed["activation"]);
    assert_eq!(f.activations().await, 1);

    // Ordinary apply still accepts another activation without the initial guard.
    let reapplied = local_cli(&concurrent, "apply", true);
    assert_eq!(reapplied["workflowsDigest"], committed["workflowsDigest"]);
    assert_ne!(
        reapplied["activation"]["activationId"],
        committed["activation"]["activationId"]
    );
    assert_eq!(f.activations().await, 2);
    f.stop().await;
}

/// Apply records the operator reference only as a keyed hash scoped to the
/// activation. The plain reference reaches no ledger column and no audit line.
/// An apply without a reference records no hash.
#[tokio::test]
async fn apply_records_only_an_activation_scoped_hash_of_the_operator_reference() {
    const REFERENCE: &str = "OPS-REFERENCE-CANARY-1042";
    let f = TwoFlowFixture::start().await;
    let pin = f.pin(&f.delayed_project, "delayed");
    let path = f.write_runtime_file("runtime.yaml", &[(DELAYED, &pin)]);
    let unnamed = local_cli(&path, "apply", true);
    assert!(
        unnamed["activation"]["operatorReferenceHash"].is_null(),
        "{unnamed}"
    );
    let first = local_cli_args(&path, &["apply", "--operator-reference", REFERENCE], true);
    let second = local_cli_args(&path, &["apply", "--operator-reference", REFERENCE], true);
    let rows: Vec<Value> = f
        .admin
        .query(
            &format!(
                "SELECT to_jsonb(a) FROM {}.coordinator_activations a ORDER BY apply_order",
                f.namespace
            ),
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(rows.len(), 3);
    assert!(rows[0]["operator_reference_hash"].is_null(), "{}", rows[0]);
    let rows = &rows[1..];
    let key = registry_platform_audit::AuditProfile::production_from_secret_bytes(
        zeroize::Zeroizing::new(vec![83; 32]),
    )
    .unwrap()
    .key_hasher();
    for (row, report) in rows.iter().zip([&first, &second]) {
        let activation_id = row["activation_id"].as_str().unwrap();
        let hash = row["operator_reference_hash"]
            .as_str()
            .expect("the activation records the operator reference hash");
        assert_eq!(
            hash,
            key.audit_reference_hash(
                "coordinator-activation-operator-reference-v1",
                activation_id,
                REFERENCE,
            )
            .unwrap()
        );
        assert_ne!(hash, REFERENCE);
        assert!(!row.to_string().contains(REFERENCE), "{row}");
        assert_eq!(report["activation"]["operatorReferenceHash"], hash);
        assert!(!report.to_string().contains(REFERENCE), "{report}");
    }
    assert_ne!(
        rows[0]["operator_reference_hash"], rows[1]["operator_reference_hash"],
        "the same reference never links two activations"
    );
    let journal = fs::read_to_string(f.root_path.join("audit.apply.jsonl")).unwrap();
    assert!(!journal.contains(REFERENCE));
    let requests: Vec<Value> = journal
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|entry| entry["phase"] == "request")
        .collect();
    assert_eq!(requests.len(), 3);
    assert!(requests[0]["record"]["operatorReference"].is_null());
    for (request, row) in requests[1..].iter().zip(rows) {
        assert_eq!(
            request["record"]["operatorReference"],
            row["operator_reference_hash"]
        );
    }
    f.stop().await;
}

/// A runtime file with more state key versions than custody can hold is
/// refused at plan and at apply before apply registers any of them.
#[tokio::test]
async fn more_than_sixteen_state_key_versions_are_refused_before_registration() {
    let mut f = TwoFlowFixture::start().await;
    let pin = f.pin(&f.delayed_project, "delayed");
    let (path, _, _) = f.runtime("state-keys.yaml", json!([pin.clone()]));
    local_cli(&path, "apply", true);
    let query = format!("SELECT state_key_commitments FROM {}.control", f.namespace);
    let before: Value = f.admin.query_one(&query, &[]).await.unwrap().get(0);
    assert_eq!(before.as_object().unwrap().len(), 1);

    for version in 2..=17u8 {
        let file = format!("state-key-{version}");
        private(&f.root_path.join(&file), &[version + 100; 32]);
        f.doc["deployment"]["stateKeys"][version.to_string()] =
            json!({"keyRef": format!("secret:file/{file}")});
    }
    let workflow_id = deployment::load_package(&PackageConfig {
        root: std::path::PathBuf::from(pin["root"].as_str().unwrap()),
        expected_digest: pin["expectedDigest"].as_str().map(ToOwned::to_owned),
    })
    .unwrap()
    .definition
    .workflow
    .id
    .clone();
    let seventeen = f.write_runtime_file("state-keys-17.yaml", &[(workflow_id.as_str(), &pin)]);
    for command in ["plan", "apply"] {
        let refused = local_cli(&seventeen, command, false);
        assert!(
            refused["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|diagnostic| diagnostic.to_string().contains("deployment.stateKeys")),
            "{command}: {refused:#}"
        );
    }
    let after: Value = f.admin.query_one(&query, &[]).await.unwrap().get(0);
    assert_eq!(after, before);
    f.stop().await;
}

/// Apply registers every configured state key version in the control row,
/// permanently, so a version the database has not registered needs a person
/// at plan even while the active version stays registered.
#[tokio::test]
async fn an_unregistered_state_key_version_needs_a_person_at_plan_until_apply_registers_it() {
    let mut f = TwoFlowFixture::start().await;
    let pin = f.pin(&f.delayed_project, "delayed");
    let (path, _, _) = f.runtime("state-keys.yaml", json!([pin.clone()]));
    local_cli(&path, "apply", true);
    let healthy = local_cli(&path, "plan", true);
    assert_eq!(healthy["appliesUnattended"], true, "{healthy:#}");

    // The operator adds version 2 and keeps version 1 active.
    private(&f.root_path.join("state-key-2"), &ROTATED_STATE_KEY);
    f.doc["deployment"]["stateKeys"]["2"] = json!({"keyRef":"secret:file/state-key-2"});
    let (added, _, _) = f.runtime("state-keys-added.yaml", json!([pin]));
    let planned = local_cli(&added, "plan", true);
    assert!(
        planned["workflows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|workflow| workflow["change"] == "unchanged"),
        "{planned:#}"
    );
    assert_eq!(planned["appliesUnattended"], false, "{planned:#}");
    let reasons = planned["unattendedReasons"].as_array().unwrap();
    assert_eq!(reasons.len(), 1, "{planned:#}");
    assert_eq!(
        reasons[0]["code"],
        "coordinator.unattended.state-key-registration"
    );
    assert_eq!(reasons[0]["path"], "deployment.stateKeys");
    let message = reasons[0]["message"].as_str().unwrap();
    assert!(message.contains("version 2"), "{message}");
    assert!(!message.contains("version 1"), "{message}");
    for secret in f.custody_secrets().await {
        assert!(!planned.to_string().contains(&secret), "{planned:#}");
    }

    let applied = local_cli(&added, "apply", true);
    assert_eq!(applied["workflowsDigest"], planned["workflowsDigest"]);
    let registered = local_cli(&added, "plan", true);
    assert_eq!(registered["appliesUnattended"], true, "{registered:#}");
    assert_eq!(registered["unattendedReasons"], json!([]));
    f.stop().await;
}

/// Apply refuses a default privilege of the migration role that grants the
/// runtime role TRIGGER on the tables it creates, so a plan whose workflows
/// are all unchanged needs a person exactly there. The migration role's
/// other default privileges, its own TRIGGER included, need no person.
#[tokio::test]
async fn a_default_trigger_grant_to_the_runtime_role_needs_a_person_at_plan_as_apply_refuses() {
    let f = TwoFlowFixture::start().await;
    let pin = f.pin(&f.delayed_project, "delayed");
    let (path, _, _) = f.runtime("trigger.yaml", json!([pin]));
    local_cli(&path, "apply", true);
    let healthy = local_cli(&path, "plan", true);
    assert_eq!(healthy["appliesUnattended"], true, "{healthy:#}");
    let migration_role: String = f
        .admin
        .query_one("SELECT quote_ident(current_user::text)", &[])
        .await
        .unwrap()
        .get(0);
    let (namespace, role) = (&f.namespace, &f.role);
    let default_privileges =
        format!("ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {namespace}");
    // Each grant is scoped to this test's schema so parallel tests that
    // share the migration role keep their own default privileges.
    for grantee in [role.as_str(), "PUBLIC"] {
        f.admin
            .batch_execute(&format!(
                "{default_privileges} GRANT TRIGGER ON TABLES TO {grantee}"
            ))
            .await
            .unwrap();
        let correction = format!("{default_privileges} REVOKE TRIGGER ON TABLES FROM {grantee}");
        let planned = local_cli(&path, "plan", true);
        assert!(
            planned["workflows"]
                .as_array()
                .unwrap()
                .iter()
                .all(|workflow| workflow["change"] == "unchanged"),
            "{grantee}: {planned:#}"
        );
        assert_eq!(
            planned["appliesUnattended"], false,
            "{grantee}: {planned:#}"
        );
        let reason = planned["unattendedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .find(|reason| reason["code"] == "coordinator.unattended.default-trigger-grant")
            .unwrap_or_else(|| panic!("{grantee}: {planned:#}"));
        assert_eq!(reason["path"], "runtimeRole");
        assert!(
            reason["message"].as_str().unwrap().contains(&correction),
            "{grantee}: {reason:#}"
        );
        let activations = f.activations().await;
        let refused = local_cli(&path, "apply", false);
        assert_eq!(
            refused["diagnostics"][0]["suggestedAction"],
            "remove default TRIGGER grants to the runtime role",
            "{grantee}: {refused:#}"
        );
        assert_eq!(f.activations().await, activations);
        f.admin.batch_execute(&correction).await.unwrap();
        let restored = local_cli(&path, "plan", true);
        assert_eq!(
            restored["appliesUnattended"], true,
            "{grantee}: {restored:#}"
        );
    }
    // The migration role's own TRIGGER, and a default privilege without
    // TRIGGER for the runtime role, are not what apply refuses.
    f.admin
        .batch_execute(&format!(
            "{default_privileges} GRANT TRIGGER ON TABLES TO {migration_role}; \
             {default_privileges} GRANT SELECT ON TABLES TO {role}"
        ))
        .await
        .unwrap();
    let planned = local_cli(&path, "plan", true);
    assert_eq!(planned["appliesUnattended"], true, "{planned:#}");
    assert_eq!(planned["unattendedReasons"], json!([]));
    local_cli(&path, "apply", true);
    f.admin
        .batch_execute(&format!(
            "{default_privileges} REVOKE SELECT ON TABLES FROM {role}"
        ))
        .await
        .unwrap();
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_initial_only_applies_record_one_activation() {
    let f = TwoFlowFixture::start().await;
    let pin = f.pin(&f.delayed_project, "delayed");
    let (runtime, _, _) = f.runtime("initial.yaml", json!([pin]));
    // Give each process its own audit file so audit custody cannot refuse
    // either writer before PostgreSQL arbitrates the concurrent activations.
    let second_runtime = f.root_path.join("parallel.yaml");
    let mut second_doc: Value = registry_platform_yaml::Reader::new(runtime.display().to_string())
        .scan(&fs::read(&runtime).unwrap())
        .unwrap()
        .expect("runtime document")
        .to_json_value();
    second_doc["deployment"]["auditFile"] = json!(f.root_path.join("parallel-audit.jsonl"));
    fs::write(
        &second_runtime,
        serde_norway::to_string(&second_doc).unwrap(),
    )
    .unwrap();
    let start = |path: &std::path::Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(["--format", "json", "--runtime-config"])
            .arg(path)
            .args(["apply", "--initial-only"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let first = start(&runtime);
    let second = start(&second_runtime);
    let (successes, refusals): (Vec<_>, Vec<_>) = [first, second]
        .into_iter()
        .map(|child| child.wait_with_output().unwrap())
        .partition(|output| output.status.success());
    assert_eq!(successes.len(), 1);
    assert_eq!(refusals.len(), 1);
    let refused: Value = serde_json::from_slice(&refusals[0].stdout).unwrap();
    assert_eq!(
        refused["diagnostics"][0]["suggestedAction"],
        "Inspect coordinatorctl deployment-status. Initial-only apply requires a database without an activation."
    );
    let applied: Value = serde_json::from_slice(&successes[0].stdout).unwrap();
    let checked = local_cli(&runtime, "deployment-status", true);
    assert_eq!(checked["active"], applied["activation"]);
    assert_eq!(f.activations().await, 1);
    f.stop().await;
}

#[tokio::test]
async fn prior_layouts_cannot_be_planned_or_activated_over_existing_work() {
    let f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "delayed");
    let governed = f.pin(&TwoFlowFixture::governed_project(), "governed");
    let (_, runtime, flows) = f.runtime("both.yaml", json!([delayed, governed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &flows, &[], None)
        .await
        .unwrap();
    let store = deployment::open(&runtime, false).await.unwrap();
    let flow = &flows.get(DELAYED).unwrap().definition;
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()});
    let run = store
        .admit(
            flow,
            input,
            "producer",
            "first",
            &runtime.binding_digest_for(&flow.workflow).unwrap(),
        )
        .await
        .unwrap();
    let (_, only_delayed, kept) = f.runtime("delayed.yaml", json!([delayed]));
    let snapshot = f.sealed_snapshot(run).await;
    let ns = &f.namespace;
    let state = format!(
        "SELECT jsonb_build_object(
            'control',(SELECT to_jsonb(c) FROM {ns}.control c),
            'ledger',(SELECT jsonb_agg(version ORDER BY version) FROM {ns}.coordinator_migrations),
            'jobs',(SELECT jsonb_agg(to_jsonb(j) ORDER BY step) FROM {ns}.jobs j))"
    );
    // An earlier layout with an empty work list is still not an empty installation.
    for (version, ledger) in [
        (12, "(12)"),
        (11, "(11)"),
        (10, "(10)"),
        (9, "(8),(9)"),
        (8, "(8)"),
    ] {
        f.admin
            .batch_execute(&format!(
                "ALTER TABLE {ns}.control DROP CONSTRAINT control_schema_version_check;
                 UPDATE {ns}.control SET schema_version={version};
                 ALTER TABLE {ns}.control ADD CONSTRAINT control_schema_version_check CHECK(schema_version={version});
                 DELETE FROM {ns}.coordinator_migrations;
                 INSERT INTO {ns}.coordinator_migrations VALUES {ledger}"
            ))
            .await
            .unwrap();
        if version == 8 {
            f.admin
                .batch_execute(&format!("DROP TABLE {ns}.run_work"))
                .await
                .unwrap();
        }
        let before: Value = f.admin.query_one(&state, &[]).await.unwrap().get(0);
        let plan = deployment::plan(&store, &only_delayed, &kept, &[GOVERNED.into()])
            .await
            .expect_err("do not propose an upgrade or removal");
        let apply = deployment::apply(&migration, &runtime, &flows, &[], None)
            .await
            .expect_err("do not convert an existing database");
        for error in [plan, apply] {
            assert_eq!(error.code, "deployment.refused");
            let repair = error.suggested_action.as_deref().unwrap();
            for part in ["no upgrade in place", "open cases", "unused namespace"] {
                assert!(repair.contains(part), "{part}: {repair}");
            }
        }
        assert_eq!(f.activations().await, 1);
        assert_eq!(f.sealed_snapshot(run).await, snapshot);
        let after: Value = f.admin.query_one(&state, &[]).await.unwrap().get(0);
        assert_eq!(after, before);
    }
    drop((store, migration));
    f.stop().await;
}

#[tokio::test]
async fn two_flows_upgrade_roll_back_and_remove_without_touching_each_other() {
    let f = TwoFlowFixture::start().await;
    let delayed_v1 = f.pin(&f.delayed_project, "delayed-v1");
    let governed_v1 = f.pin(&TwoFlowFixture::governed_project(), "governed-v1");
    let workflow_path = f.delayed_project.join("workflow.yaml");
    let mut workflow: Value = yaml_value(
        &fs::read_to_string(&workflow_path).unwrap(),
        registry_coordinator::authoring::API_VERSION,
        registry_coordinator::authoring::KIND,
    )
    .unwrap();
    workflow["project"]["version"] = json!("2");
    let deadline = workflow["workflow"]["deadlineSeconds"].as_u64().unwrap();
    workflow["workflow"]["deadlineSeconds"] = json!(deadline + 1);
    fs::write(&workflow_path, serde_norway::to_string(&workflow).unwrap()).unwrap();
    let delayed_v2 = f.pin(&f.delayed_project, "delayed-v2");
    let digest = |pin: &Value| pin["expectedDigest"].as_str().unwrap().to_owned();

    // Install both workflows in one activation.
    let (both_path, runtime, workflows) = f.runtime("both.yaml", json!([delayed_v1, governed_v1]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    let applied = deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    assert_eq!(
        changes(&applied),
        pairs(&[(DELAYED, "install"), (GOVERNED, "install")])
    );
    assert_eq!(applied.workflows_digest, workflows.digest());
    assert_eq!(applied.activation.package_digest, workflows.digest());
    let installed = json!({DELAYED: digest(&delayed_v1), GOVERNED: digest(&governed_v1)});
    assert_eq!(f.active_flows().await, installed);
    let planned = local_cli(&both_path, "plan", true);
    assert_eq!(planned["workflowsDigest"], workflows.digest());
    assert_eq!(planned["appliesUnattended"], true, "{planned:#}");
    assert_eq!(planned["unattendedReasons"], json!([]));
    for (index, flow, pin) in [(0, DELAYED, &delayed_v1), (1, GOVERNED, &governed_v1)] {
        assert_eq!(planned["workflows"][index]["workflow"], flow);
        assert_eq!(planned["workflows"][index]["change"], "unchanged");
        assert_eq!(planned["workflows"][index]["packageDigest"], digest(pin));
        assert_eq!(
            planned["workflows"][index]["activePackageDigest"],
            digest(pin)
        );
    }
    let checked = local_cli(&both_path, "deployment-status", true);
    assert_eq!(checked["workflowsDigest"], workflows.digest());
    assert_eq!(checked["workflows"], installed);

    // One service and one HTTP surface serve both workflows.
    let store = deployment::open(&runtime, false).await.unwrap();
    deployment::check(&store, &runtime, workflows.digest())
        .await
        .unwrap();
    let d = deployment::config(&runtime).unwrap();
    let authenticator = Arc::new(
        d.authenticator(&runtime.secret_providers, runtime.development.as_ref())
            .await
            .unwrap(),
    );
    let adapters = Arc::new(HttpAdapters::new(&runtime).unwrap());
    let (origin, server) = serve_fixture(HttpState {
        recovery_only: false,
        store: store.clone(),
        runtime: runtime.clone(),
        workflows: workflows.clone(),
        authenticator: authenticator.clone(),
        adapters: adapters.clone(),
    })
    .await;
    let http = registry_platform_httputil::reqwest_client();
    let producer_a = f.token("producer-a", "owner-a", "coordinator:start");
    let producer_b = f.token("producer-b", "owner-b", "coordinator:start");
    let producer_wide = f.token("producer-wide", "owner-wide", "coordinator:start");
    let operator_a = f.token("operator-a", "operator-a", "coordinator:operate");
    let operator = f.token("operator", "operator", "coordinator:operate");
    let delayed_input = json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()});
    let governed_input = json!({"applicationId":"00000000-0000-4000-8000-000000000002"});
    let (status, body) = start_run(
        &http,
        &origin,
        &producer_a,
        "a-1",
        DELAYED,
        delayed_input.clone(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["workflow"], DELAYED);
    let delayed_run = body["runId"].as_str().unwrap().to_owned();
    let delayed_revision = body["workflowRevision"].as_str().unwrap().to_owned();
    let (status, body) = start_run(
        &http,
        &origin,
        &producer_b,
        "b-1",
        GOVERNED,
        governed_input.clone(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["workflow"], GOVERNED);
    let governed_run = body["runId"].as_str().unwrap().to_owned();

    // A caller allowed only flow A is refused on flow B, and a flow the caller
    // may name but the deployment does not serve is absent. Neither admits.
    let (status, body) = start_run(
        &http,
        &origin,
        &producer_a,
        "a-on-b",
        GOVERNED,
        governed_input.clone(),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("operation.not-authorized"))
    );
    let (status, body) = start_run(
        &http,
        &origin,
        &producer_wide,
        "retired",
        "retired-flow",
        governed_input.clone(),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("operation.not-authorized"))
    );
    assert!(body.get("suggestedAction").is_none());
    let admitted: i64 = f
        .admin
        .query_one(&format!("SELECT count(*) FROM {}.runs", f.namespace), &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(admitted, 2, "refused starts admit nothing");

    // Read and list routes cross workflows only as far as the caller's policy.
    assert_eq!(
        list_flows(&http, &origin, &operator).await,
        [DELAYED, GOVERNED]
    );
    assert_eq!(list_flows(&http, &origin, &operator_a).await, [DELAYED]);
    assert_eq!(list_flows(&http, &origin, &producer_b).await, [GOVERNED]);

    // Model unconfirmed visits without dispatching reminders or opening a handover.
    let delayed_run_id = Uuid::parse_str(&delayed_run).unwrap();
    let governed_run_id = Uuid::parse_str(&governed_run).unwrap();
    f.admin
        .execute(
            &format!(
                "INSERT INTO {0}.run_work(run_id,workflow_id,step,visit,state,body)
                 SELECT r.run_id,r.workflow_id,'remind',visit,'unknown','{{}}'
                 FROM {0}.runs r CROSS JOIN generate_series(1,2) visit
                 WHERE r.run_id=$1 OR r.run_id=$2 AND visit=1",
                f.namespace
            ),
            &[&delayed_run_id, &governed_run_id],
        )
        .await
        .unwrap();

    // Seeing one's own runs does not confer access to reminder receipts.
    let unknown = format!("{origin}/v1/runs?reminder=unknown");
    let response = http
        .get(&unknown)
        .bearer_auth(&producer_b)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        "operation.not-authorized"
    );

    for filter in [
        "current=true",
        "waiting=true",
        "waitEndsBefore=2126-01-01T00:00:00Z",
        "openWork=true",
        "reminder=retry",
        "reminder=rejected",
        "ranOut=wait&ranOutAfter=2026-10-01T00:00:00Z&ranOutBefore=2026-10-08T00:00:00Z",
    ] {
        let response = http
            .get(format!("{origin}/v1/runs?{filter}"))
            .bearer_auth(&producer_b)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403, "{filter}");
    }
    // A workflow outside the policy gives the same answer as an absent one.
    for workflow in [GOVERNED, "absent"] {
        let response = http
            .get(format!("{origin}/v1/runs?workflow={workflow}&current=true"))
            .bearer_auth(&operator_a)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.json::<Value>().await.unwrap(),
            json!({"runs": []}),
            "{workflow}"
        );
    }
    let counts = |credential: &str, query: &str| {
        let request = http
            .get(format!("{origin}/v1/run-counts{query}"))
            .bearer_auth(credential);
        async move {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), 200);
            response.json::<Value>().await.unwrap()
        }
    };
    for invalid in [
        "runs?ranOut=wait",
        "run-counts?ranOutAfter=2026-10-01T00:00:00Z",
    ] {
        let response = http
            .get(format!("{origin}/v1/{invalid}"))
            .bearer_auth(&operator_a)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400, "{invalid}");
        let problem = response.json::<Value>().await.unwrap();
        assert_eq!(problem["code"], "request.invalid", "{invalid}");
    }
    let own = counts(&operator_a, "").await;
    assert_eq!(own["scope"], json!({"workflows": [DELAYED]}));
    assert_eq!(own["runsWithUnconfirmedReminder"], 1);
    let both = counts(&operator, "").await;
    assert_eq!(both["scope"], json!({"workflows": [DELAYED, GOVERNED]}));
    assert_eq!(both["runsWithUnconfirmedReminder"], 2);
    for workflow in [GOVERNED, "absent"] {
        let hidden = counts(&operator_a, &format!("?workflow={workflow}")).await;
        assert_eq!(hidden["scope"], json!({"workflows": []}), "{workflow}");
        assert_eq!(hidden["groups"], json!([]), "{workflow}");
        assert_eq!(hidden["runsWithUnconfirmedReminder"], 0, "{workflow}");
        assert_eq!(hidden["ranOut"]["steps"], json!([]), "{workflow}");
    }

    // Multiple visits occupy just one place on a page, within the operator's scope.
    for (credential, query, expected) in [
        (&operator_a, "&limit=1", vec![&delayed_run]),
        (&operator, "", vec![&delayed_run, &governed_run]),
        (&operator, "&state=finished", vec![]),
    ] {
        let response = http
            .get(format!("{unknown}{query}"))
            .bearer_auth(credential)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let page: Value = response.json().await.unwrap();
        let runs = page["runs"].as_array().unwrap();
        assert_eq!(runs.len(), expected.len());
        for id in expected {
            assert!(runs.iter().any(|run| run["runId"] == id.as_str()));
        }
        assert!(page.get("nextCursor").is_none());
    }

    let settled = f
        .admin
        .execute(
            &format!(
                "UPDATE {}.run_work SET state='rejected'
                 WHERE run_id IN ($1,$2) AND step='remind' AND state='unknown'",
                f.namespace
            ),
            &[&delayed_run_id, &governed_run_id],
        )
        .await
        .unwrap();
    assert_eq!(settled, 3);
    let response = http
        .get(&unknown)
        .bearer_auth(&operator_a)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.json::<Value>().await.unwrap()["runs"], json!([]));

    // Paging preserves the caller and flow policy, and both the exact state
    // filter and the attention grouping are applied before the page limit.
    f.admin
        .execute(
            &format!(
                "UPDATE {}.runs SET restore_review_required=true WHERE run_id IN ($1,$2)",
                f.namespace
            ),
            &[&delayed_run_id, &governed_run_id],
        )
        .await
        .unwrap();
    for (credential, expected_run) in [
        (&producer_a, delayed_run.as_str()),
        (&producer_b, governed_run.as_str()),
    ] {
        let response = http
            .get(format!("{origin}/v1/runs?limit=10&attention=true"))
            .bearer_auth(credential)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let page: Value = response.json().await.unwrap();
        assert_eq!(page["runs"].as_array().unwrap().len(), 1);
        assert_eq!(page["runs"][0]["runId"], expected_run);
        assert_eq!(page["runs"][0]["state"], "attention");
    }
    let first_page: Value = http
        .get(format!("{origin}/v1/runs?limit=1"))
        .bearer_auth(&operator)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cursor = first_page["nextCursor"].as_str().unwrap();
    for request in [
        http.get(format!("{origin}/v1/runs?limit=1&cursor={cursor}"))
            .bearer_auth(&producer_b),
        http.get(format!("{origin}/v1/runs?limit=1&cursor={cursor}"))
            .bearer_auth(&operator_a),
        http.get(format!(
            "{origin}/v1/runs?limit=1&cursor={cursor}&state=attention"
        ))
        .bearer_auth(&operator),
        http.get(format!(
            "{origin}/v1/runs?limit=1&cursor={cursor}&attention=true"
        ))
        .bearer_auth(&operator),
        http.get(format!(
            "{origin}/v1/runs?limit=1&cursor={cursor}&reminder=unknown"
        ))
        .bearer_auth(&operator),
    ] {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 400);
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "request.invalid"
        );
    }
    let attention_page: Value = http
        .get(format!("{origin}/v1/runs?limit=10&state=attention"))
        .bearer_auth(&operator)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(attention_page["runs"].as_array().unwrap().len(), 2);
    f.admin
        .execute(
            &format!(
                "UPDATE {}.runs SET restore_review_required=false WHERE run_id IN ($1,$2)",
                f.namespace
            ),
            &[&delayed_run_id, &governed_run_id],
        )
        .await
        .unwrap();
    for (credential, run, expected) in [
        (&operator, &governed_run, 200),
        (&operator_a, &delayed_run, 200),
        (&operator_a, &governed_run, 404),
        (&producer_b, &governed_run, 200),
    ] {
        let response = http
            .get(format!("{origin}/v1/runs/{run}"))
            .bearer_auth(credential)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }

    // A deployment-wide action is an operator's, whichever workflows its policy
    // lists for run actions. A policy without the action is refused, and the
    // refusal changes nothing.
    for (credential, expected) in [(&operator_a, 200), (&operator, 200), (&producer_a, 403)] {
        let response = http
            .get(format!("{origin}/v1/doctor"))
            .bearer_auth(credential)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    let control_before: Value = f
        .admin
        .query_one(
            &format!("SELECT to_jsonb(c) FROM {}.control c", f.namespace),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    for (path, body) in [
        (
            "restore-hold",
            json!({"reasonCode":"database-restore","operatorReference":"FLOW-A-1"}),
        ),
        (
            "release-restore-hold",
            json!({"reasonCode":"database-restore","operatorReference":"FLOW-A-1"}),
        ),
        (
            "release-admission-hold",
            json!({"reasonCode":"database-restore","operatorReference":"FLOW-A-1","admissionHistoryComplete":true,"priorDeploymentFenced":true}),
        ),
        (
            "complete-execution-recovery",
            json!({"reasonCode":"database-restore","operatorReference":"FLOW-A-1","executionHistoryComplete":true,"priorDeploymentFenced":true}),
        ),
        (
            "retention",
            json!({"before":Utc::now().to_rfc3339(),"limit":10}),
        ),
    ] {
        let response = http
            .post(format!("{origin}/v1/{path}"))
            .bearer_auth(&producer_a)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403, "{path}");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "operation.not-authorized", "{path}");
    }
    let control_after: Value = f
        .admin
        .query_one(
            &format!("SELECT to_jsonb(c) FROM {}.control c", f.namespace),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(control_after, control_before);

    // Upgrading flow A leaves flow B's active package and runs untouched, and
    // the run in flight on A keeps the definition it was admitted with.
    let governed_before = f.run_rows(GOVERNED).await;
    let delayed_before = f.run_rows(DELAYED).await;
    let (upgrade_path, upgraded_runtime, upgraded) =
        f.runtime("upgrade.yaml", json!([delayed_v2, governed_v1]));
    let planned = local_cli(&upgrade_path, "plan", true);
    assert_eq!(planned["workflows"][0]["change"], "replace");
    assert_eq!(planned["appliesUnattended"], false);
    assert_eq!(
        planned["unattendedReasons"],
        json!([{
            "code": "coordinator.unattended.workflow-replaced",
            "path": "workflows",
            "message": format!("apply would replace workflow {DELAYED}; a workflow is a procedure its owner signs")
        }])
    );
    assert_eq!(
        planned["workflows"][0]["packageDigest"],
        digest(&delayed_v2)
    );
    assert_eq!(
        planned["workflows"][0]["activePackageDigest"],
        digest(&delayed_v1)
    );
    assert_eq!(planned["workflows"][1]["change"], "unchanged");
    // This plan reads the live runs without waiting for the admission lock.
    f.admin
        .batch_execute(&format!(
            "BEGIN; SELECT id FROM {}.admission_lock WHERE id FOR UPDATE",
            f.namespace
        ))
        .await
        .unwrap();
    let beside = local_cli(&upgrade_path, "plan", true);
    f.admin.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(beside["unattendedReasons"], planned["unattendedReasons"]);
    // A live run that it cannot read is a reason of its own, never silence.
    let sealed = f.sealed_snapshot(delayed_run_id).await;
    f.replace_snapshot(
        delayed_run_id,
        &refused_snapshot::not_run_owned(),
        &[99; 32],
    )
    .await;
    let unread = local_cli(&upgrade_path, "plan", true);
    f.set_sealed_snapshot(delayed_run_id, &sealed).await;
    let codes: Vec<_> = unread["unattendedReasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|reason| reason["code"].as_str().unwrap())
        .collect();
    assert_eq!(
        codes,
        [
            "coordinator.unattended.workflow-replaced",
            "coordinator.unattended.live-runs-unread"
        ]
    );
    assert!(unread.get("conflictingRuns").is_none(), "{unread:#}");
    let applied = deployment::apply(&migration, &upgraded_runtime, &upgraded, &[], None)
        .await
        .unwrap();
    assert_eq!(
        changes(&applied),
        pairs(&[(DELAYED, "replace"), (GOVERNED, "unchanged")])
    );
    assert_eq!(
        f.active_flows().await,
        json!({DELAYED: digest(&delayed_v2), GOVERNED: digest(&governed_v1)})
    );
    assert_eq!(f.run_rows(GOVERNED).await, governed_before);
    assert_eq!(f.run_rows(DELAYED).await, delayed_before);
    // Every apply fences services started under the previous set.
    assert!(deployment::check(&store, &runtime, workflows.digest())
        .await
        .is_err());
    let (status, _) = start_run(
        &http,
        &origin,
        &producer_b,
        "b-stale",
        GOVERNED,
        governed_input.clone(),
    )
    .await;
    assert_ne!(status, 200, "a fenced service admits nothing");
    server.abort();
    // The fixture service owns its durable audit writer. Reuse that custody
    // while pinning the restarted service view to the upgraded set.
    let upgraded_store = Arc::new(
        store
            .as_ref()
            .clone()
            .with_workflows_digest(upgraded.digest().to_owned()),
    );
    deployment::check(&upgraded_store, &upgraded_runtime, upgraded.digest())
        .await
        .unwrap();
    for run in [&delayed_run, &governed_run] {
        let status = upgraded_store.status(run.parse().unwrap()).await.unwrap();
        assert_eq!(status.state, "running");
    }
    let (origin, server) = serve_fixture(HttpState {
        recovery_only: false,
        store: upgraded_store.clone(),
        runtime: upgraded_runtime.clone(),
        workflows: upgraded.clone(),
        authenticator: authenticator.clone(),
        adapters: adapters.clone(),
    })
    .await;
    let active_revision = &upgraded.get(DELAYED).unwrap().definition.digest;
    assert_ne!(&delayed_revision, active_revision);
    let before = f.run_rows(DELAYED).await;
    let stale = http
        .post(format!("{origin}/v1/runs"))
        .bearer_auth(&producer_a)
        .header("Idempotency-Key", "stale-new-key")
        .json(
            &json!({"workflow":DELAYED,"workflowRevision":delayed_revision,"input":delayed_input}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), 409);
    assert_eq!(
        stale.json::<Value>().await.unwrap()["code"],
        "workflow.revision-mismatch"
    );
    assert_eq!(f.run_rows(DELAYED).await, before);
    let recovered = http
        .post(format!("{origin}/v1/runs"))
        .bearer_auth(&producer_a)
        .header("Idempotency-Key", "a-1")
        .json(
            &json!({"workflow":DELAYED,"workflowRevision":delayed_revision,"input":delayed_input}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(recovered.status(), 200);
    let recovered: Value = recovered.json().await.unwrap();
    assert_eq!(recovered["runId"], delayed_run);
    assert_eq!(recovered["workflowRevision"], delayed_revision);
    let reinterpreted = http
        .post(format!("{origin}/v1/runs"))
        .bearer_auth(&producer_a)
        .header("Idempotency-Key", "a-1")
        .json(&json!({"workflow":DELAYED,"workflowRevision":active_revision,"input":delayed_input}))
        .send()
        .await
        .unwrap();
    assert_eq!(reinterpreted.status(), 409);
    assert_eq!(
        reinterpreted.json::<Value>().await.unwrap()["code"],
        "idempotency.key-reused"
    );
    let (status, body) = start_run(
        &http,
        &origin,
        &producer_a,
        "a-2",
        DELAYED,
        delayed_input.clone(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["workflowRevision"],
        upgraded.get(DELAYED).unwrap().definition.digest
    );
    server.abort();

    // Rolling flow A back leaves flow B where it was.
    let governed_before = f.run_rows(GOVERNED).await;
    let applied = deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    assert_eq!(
        changes(&applied),
        pairs(&[(DELAYED, "replace"), (GOVERNED, "unchanged")])
    );
    assert_eq!(f.active_flows().await, installed);
    assert_eq!(applied.activation.package_digest, workflows.digest());
    assert_eq!(
        applied.activation.predecessor_package_digest.as_deref(),
        Some(upgraded.digest())
    );
    assert_eq!(f.run_rows(GOVERNED).await, governed_before);
    assert_eq!(f.activations().await, 3);

    // Removing flow B is explicit and refused while B has live runs.
    let (only_path, only_delayed_runtime, only_delayed) =
        f.runtime("only-delayed.yaml", json!([delayed_v1]));
    for (remove, code) in [
        (vec![], "deployment.workflow-unlisted"),
        (vec![GOVERNED.to_owned()], "deployment.workflow-live-runs"),
        (vec![DELAYED.to_owned()], "deployment.refused"),
        (vec!["retired-flow".to_owned()], "deployment.refused"),
    ] {
        let error = deployment::apply(
            &migration,
            &only_delayed_runtime,
            &only_delayed,
            &remove,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, code, "{remove:?}");
    }
    let refused = local_cli(&only_path, "plan", false);
    assert_eq!(
        refused["diagnostics"][0]["code"],
        "coordinator.deployment.workflow-unlisted"
    );
    assert!(refused["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("--remove-workflow"));
    assert_eq!(f.activations().await, 3);
    assert_eq!(f.active_flows().await, installed);
    assert_eq!(f.run_rows(GOVERNED).await, governed_before);

    // Once B's runs are terminal, the explicit removal leaves A in place and
    // B's settled runs readable.
    let governed_id: Uuid = governed_run.parse().unwrap();
    f.admin.execute(&format!("UPDATE {}.runs SET state='cancelled',cancel_requested=true,restore_review_required=false WHERE run_id=$1", f.namespace), &[&governed_id]).await.unwrap();
    fixture_job_state(&f.admin, &f.namespace, governed_id, "dead-lettered", false).await;
    let planned = local_cli_args(&only_path, &["plan", "--remove-workflow", GOVERNED], true);
    assert_eq!(planned["workflows"][1]["workflow"], GOVERNED);
    assert_eq!(planned["workflows"][1]["change"], "remove");
    assert_eq!(planned["appliesUnattended"], false);
    assert_eq!(
        planned["unattendedReasons"][0]["code"],
        "coordinator.unattended.workflow-removed"
    );
    let applied = deployment::apply(
        &migration,
        &only_delayed_runtime,
        &only_delayed,
        &[GOVERNED.to_owned()],
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        changes(&applied),
        pairs(&[(DELAYED, "unchanged"), (GOVERNED, "remove")])
    );
    assert_eq!(
        f.active_flows().await,
        json!({DELAYED: digest(&delayed_v1)})
    );
    let remaining = store
        .as_ref()
        .clone()
        .with_workflows_digest(only_delayed.digest().to_owned());
    deployment::check(&remaining, &only_delayed_runtime, only_delayed.digest())
        .await
        .unwrap();
    assert_eq!(
        remaining.status(governed_id).await.unwrap().state,
        "cancelled"
    );
    drop(migration);
    f.stop().await;
}

/// A deployment operator lists no flow: every deployment-wide action reaches
/// each flow the deployment serves, including a flow added after the policy
/// was written, while no run of any flow is within its reach.
#[tokio::test]
async fn deployment_operators_act_on_every_flow_without_a_flow_list() {
    let f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "delayed");
    let governed = f.pin(&TwoFlowFixture::governed_project(), "governed");
    let (_, runtime, workflows) = f.runtime("delayed.yaml", json!([delayed.clone()]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let store = deployment::open(&runtime, false).await.unwrap();
    let d = deployment::config(&runtime).unwrap();
    let authenticator = Arc::new(
        d.authenticator(&runtime.secret_providers, runtime.development.as_ref())
            .await
            .unwrap(),
    );
    let adapters = Arc::new(HttpAdapters::new(&runtime).unwrap());
    let http = registry_platform_httputil::reqwest_client();
    let deployment_operator = f.token(
        "deployment-operator",
        "deployment-operator",
        "coordinator:operate",
    );
    let producer_a = f.token("producer-a", "owner-a", "coordinator:start");
    let doctor = |origin: &str| {
        http.get(format!("{origin}/v1/doctor"))
            .bearer_auth(&deployment_operator)
            .send()
    };

    let (origin, server) = serve_fixture(HttpState {
        recovery_only: false,
        store: store.clone(),
        runtime: runtime.clone(),
        workflows: workflows.clone(),
        authenticator: authenticator.clone(),
        adapters: adapters.clone(),
    })
    .await;
    let response = doctor(&origin).await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.headers().contains_key("strict-transport-security"));
    let baseline: Value = response.json().await.unwrap();
    assert_eq!(baseline["activationReady"], true);
    assert_eq!(
        baseline["shutdownGraceSeconds"],
        runtime.shutdown_grace().as_secs()
    );
    let limits = baseline["connections"].as_object().unwrap();
    assert!(limits.keys().eq(runtime.connections.keys()));
    assert_eq!(limits["applications"]["automaticRepeatSeconds"], 3600);
    assert!(limits["notices"].get("automaticRepeatSeconds").is_none());
    assert!(limits
        .values()
        .all(|limits| limits["maximumConcurrentCalls"].as_u64() >= Some(1)));

    let mismatch = registry_platform_config::declared_from(Some("development"), None).unwrap();
    let mut opposite_runtime = runtime.as_ref().clone();
    opposite_runtime.posture = Some(registry_platform_config::PostureReport::new(mismatch));
    let (opposite_origin, opposite_server) = serve_fixture(HttpState {
        recovery_only: false,
        store: store.clone(),
        runtime: Arc::new(opposite_runtime),
        workflows: workflows.clone(),
        authenticator: authenticator.clone(),
        adapters: adapters.clone(),
    })
    .await;
    let response = doctor(&opposite_origin).await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(!response.headers().contains_key("strict-transport-security"));
    let mut mismatch: Value = response.json().await.unwrap();
    assert_eq!(mismatch["activationReady"], false);
    let findings = mismatch["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["code"], "platform.activation.posture-mismatch");
    let message = findings[0]["message"].as_str().unwrap();
    assert!(
        message.contains("production") && message.contains("development"),
        "{message}"
    );
    mismatch["activationReady"] = json!(true);
    mismatch["findings"] = json!([]);
    assert_eq!(mismatch, baseline);
    opposite_server.abort();
    let (status, body) = start_run(
        &http,
        &origin,
        &producer_a,
        "a-1",
        DELAYED,
        json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let delayed_run = body["runId"].as_str().unwrap().to_owned();
    server.abort();

    // Add the governed flow. No policy changes, and the deployment operator
    // still takes every deployment-wide action against both workflows.
    let (_, both_runtime, both) = f.runtime("both.yaml", json!([delayed, governed]));
    deployment::apply(&migration, &both_runtime, &both, &[], None)
        .await
        .unwrap();
    drop(migration);
    let both_store = Arc::new(
        store
            .as_ref()
            .clone()
            .with_workflows_digest(both.digest().to_owned()),
    );
    let (origin, server) = serve_fixture(HttpState {
        recovery_only: false,
        store: both_store.clone(),
        runtime: both_runtime.clone(),
        workflows: both.clone(),
        authenticator: authenticator.clone(),
        adapters: adapters.clone(),
    })
    .await;
    let response = doctor(&origin).await.unwrap();
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["activationReady"], true, "{body}");
    // The hold, the attestation and both releases complete in order, with the
    // delayed run still waiting.
    for (path, body, answer) in [
        (
            "restore-hold",
            json!({"reasonCode":"database-restore","operatorReference":"DEP-WIDE-1"}),
            json!({"restoreHold":true}),
        ),
        (
            "complete-execution-recovery",
            json!({"reasonCode":"database-restore","operatorReference":"DEP-WIDE-1","executionHistoryComplete":true,"priorDeploymentFenced":true}),
            json!({"executionRecoveryReviewed":true}),
        ),
        (
            "release-restore-hold",
            json!({"reasonCode":"database-restore","operatorReference":"DEP-WIDE-1"}),
            json!({"restoreHold":false}),
        ),
        (
            "release-admission-hold",
            json!({"reasonCode":"database-restore","operatorReference":"DEP-WIDE-1","admissionHistoryComplete":true,"priorDeploymentFenced":true}),
            json!({"admissionsHold":false}),
        ),
        (
            "retention",
            json!({"before":Utc::now().to_rfc3339(),"limit":10}),
            json!({"erased":0}),
        ),
    ] {
        let response = http
            .post(format!("{origin}/v1/{path}"))
            .bearer_auth(&deployment_operator)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{path}");
        assert_eq!(response.json::<Value>().await.unwrap(), answer, "{path}");
    }

    // Run actions stay scoped by workflow operatorProfiles, and this profile is
    // in none: individual run lookups answer 404 run.not-visible, list answers
    // an empty page, and start answers 403 operation.not-authorized.
    let response = http
        .get(format!("{origin}/v1/runs/{delayed_run}"))
        .bearer_auth(&deployment_operator)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        "run.not-visible"
    );
    let list_response = http
        .get(format!("{origin}/v1/runs?limit=10"))
        .bearer_auth(&deployment_operator)
        .send()
        .await
        .unwrap();
    assert_eq!(list_response.status(), 200);
    assert!(list_response.json::<Value>().await.unwrap()["runs"]
        .as_array()
        .unwrap()
        .is_empty());
    let (status, body) = start_run(
        &http,
        &origin,
        &deployment_operator,
        "operator-start",
        GOVERNED,
        json!({"applicationId":"00000000-0000-4000-8000-000000000002"}),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("operation.not-authorized"))
    );
    server.abort();
    f.stop().await;
}

/// Forward the service's standard error line by line, so a test can wait for
/// one event without blocking the runtime that serves the fixture issuer.
fn stderr_lines(child: &mut ServiceProcess) -> tokio::sync::mpsc::UnboundedReceiver<String> {
    let stderr = child.stderr.take().unwrap();
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in std::io::BufRead::lines(std::io::BufReader::new(stderr)) {
            let Ok(line) = line else { break };
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    receiver
}

#[tokio::test]
#[should_panic(expected = "cannot bind the configured private listener")]
async fn readiness_probe_reports_a_bind_failure_before_polling_http() {
    let (sender, mut lines) = tokio::sync::mpsc::unbounded_channel();
    sender
        .send("listener-unavailable: cannot bind the configured private listener".to_owned())
        .unwrap();
    drop(sender);
    await_service_start(&mut lines, &mut Vec::new()).await;
}

/// Wait for this child process's post-bind startup event before probing its
/// configured port. EOF preserves every stderr line for the failure report.
async fn await_service_start(
    lines: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    seen: &mut Vec<String>,
) {
    await_line(lines, seen, "serving Registry Coordinator").await;
}

async fn assert_service_running(
    child: &mut ServiceProcess,
    lines: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    seen: &mut Vec<String>,
) {
    if let Some(status) = child.try_wait().unwrap() {
        while let Some(line) = lines.recv().await {
            seen.push(line);
        }
        panic!("service exited after readiness ({status}): {seen:#?}");
    }
}

/// Wait up to 20 seconds for a line containing `needle`, keeping every line read.
async fn await_line(
    lines: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    seen: &mut Vec<String>,
    needle: &str,
) {
    let found = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while let Some(line) = lines.recv().await {
            let found = line.contains(needle);
            seen.push(line);
            if found {
                return true;
            }
        }
        false
    })
    .await;
    assert_eq!(found, Ok(true), "no line containing {needle}: {seen:#?}");
}

/// A worker poll that fails is retried only after the deployment is confirmed
/// again. A database the runtime role cannot reach holds the worker without
/// stopping the service; a moved activation found the same way stops it.
#[tokio::test]
async fn the_service_waits_out_an_unreachable_database_and_stops_on_a_moved_activation() {
    let mut f = TwoFlowFixture::start().await;
    let port = next_service_port();
    let origin = format!("http://127.0.0.1:{port}");
    f.doc["deployment"]["listener"]["bind"] = json!(format!("127.0.0.1:{port}"));
    let delayed = f.pin(&f.delayed_project, "delayed");
    let governed = f.pin(&TwoFlowFixture::governed_project(), "governed");
    // The service process keeps its own durable audit file.
    let audit = f.doc["deployment"]["auditFile"].clone();
    f.doc["deployment"]["auditFile"] = json!(f.root_path.join("service-audit.jsonl"));
    let (service_path, _, _) = f.runtime("service.yaml", json!([delayed.clone()]));
    f.doc["deployment"]["auditFile"] = audit;
    let (_, runtime, workflows) = f.runtime("delayed.yaml", json!([delayed.clone()]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let store = deployment::open(&runtime, false).await.unwrap();
    let http = registry_platform_httputil::reqwest_client();
    let mut child = spawn_service(&service_path, false);
    let mut lines = stderr_lines(&mut child);
    let mut seen = Vec::new();
    await_service_start(&mut lines, &mut seen).await;
    probe_service_readiness(&http, &origin, std::time::Duration::from_secs(10))
        .await
        .unwrap_or_else(|diagnostic| {
            while let Ok(line) = lines.try_recv() {
                seen.push(line);
            }
            panic!(
                "service was not ready: {diagnostic}; child_exit={:?}; {seen:#?}",
                child.try_wait().unwrap()
            )
        });
    assert_service_running(&mut child, &mut lines, &mut seen).await;

    // Refuse the runtime role new sessions and end the ones it holds.
    f.disconnect_runtime_role().await;
    let unreachable = deployment::check(&store, &runtime, workflows.digest())
        .await
        .unwrap_err();
    assert_eq!(unreachable.code, "store-unavailable");
    assert_eq!(
        unreachable.suggested_action.as_deref(),
        Some("restore database connectivity")
    );
    await_line(&mut lines, &mut seen, "worker-unavailable").await;
    await_line(&mut lines, &mut seen, "store-unavailable").await;
    assert!(
        child.try_wait().unwrap().is_none(),
        "an unreachable database must not stop the service: {seen:#?}"
    );
    assert_eq!(
        http.get(format!("{origin}/ready"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    let (status, body) = start_run(
        &http,
        &origin,
        &f.token("producer-a", "owner-a", "coordinator:start"),
        "outage-1",
        DELAYED,
        json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()}),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (503, Some("service.unavailable"))
    );
    assert!(body.get("suggestedAction").is_none());

    f.admin
        .batch_execute(&format!("ALTER ROLE {} LOGIN", f.role))
        .await
        .unwrap();
    await_line(&mut lines, &mut seen, "worker loop resumed").await;
    assert!(child.try_wait().unwrap().is_none());
    probe_service_readiness(&http, &origin, std::time::Duration::from_secs(10))
        .await
        .unwrap_or_else(|diagnostic| panic!("service did not recover: {diagnostic}"));

    // Applying another set of packages moves the activation under the service.
    let resumed = seen.len();
    let (_, both_runtime, both) = f.runtime("both.yaml", json!([delayed, governed]));
    deployment::apply(&migration, &both_runtime, &both, &[], None)
        .await
        .unwrap();
    assert!(!await_service_exit(&mut child).await.success());
    while let Some(line) = lines.recv().await {
        seen.push(line);
    }
    let after = &seen[resumed..];
    let refused_poll = after
        .iter()
        .position(|line| line.contains("worker-unavailable"));
    let stopped = after
        .iter()
        .position(|line| line.starts_with("deployment.refused"));
    assert!(
        matches!((refused_poll, stopped), (Some(poll), Some(stop)) if poll < stop),
        "the worker transaction refuses the moved activation, then the confirmation stops the service: {seen:#?}"
    );
    assert!(
        !after
            .iter()
            .any(|line| line.contains("worker loop resumed")),
        "no poll succeeds under a moved activation: {seen:#?}"
    );
    drop((store, migration));
    f.stop().await;
}

/// Once apply registers a rotated key set, a router still serving the old
/// runtime file refuses by name: a start answers 409 `state-key-custody` and
/// admits nothing, and readiness answers not ready. Neither answer names a
/// key or a key commitment. The runtime file apply registered serves again.
#[tokio::test]
async fn a_rotated_key_set_refuses_starts_and_readiness_on_the_old_runtime_file() {
    let mut f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "delayed");
    let (_, runtime, workflows) = f.runtime("delayed.yaml", json!([delayed.clone()]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();
    probe_service_readiness(&http, &origin, std::time::Duration::from_secs(10))
        .await
        .unwrap_or_else(|diagnostic| panic!("router was not ready: {diagnostic}"));

    f.rotate_state_keys();
    // The first apply still holds its audit file's single-writer lock.
    f.doc["deployment"]["auditFile"] = json!(f.root_path.join("rotated-audit.jsonl"));
    let (_, rotated, rotated_flows) = f.runtime("rotated.yaml", json!([delayed]));
    let rotation = deployment::open_ctl(&rotated, true).await.unwrap();
    deployment::apply(&rotation, &rotated, &rotated_flows, &[], None)
        .await
        .unwrap();
    let secrets = f.custody_secrets().await;

    let producer = f.token("producer-a", "owner-a", "coordinator:start");
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()});
    let (status, refused) = start_run(
        &http,
        &origin,
        &producer,
        "custody-1",
        DELAYED,
        input.clone(),
    )
    .await;
    assert_eq!(
        (status, refused["code"].as_str()),
        (409, Some("deployment.refused")),
        "{refused}"
    );
    // The caller is not the deployment's operator: the problem carries no
    // configuration key and no operator fix.
    assert!(
        refused.get("suggestedAction").is_none()
            && !refused.to_string().contains("deployment.stateKeys"),
        "{refused}"
    );
    assert_eq!(f.run_rows(DELAYED).await, json!({"runs":null,"jobs":null}));
    let response = http.get(format!("{origin}/ready")).send().await.unwrap();
    assert_eq!(response.status(), 503);
    let readiness = response.text().await.unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&readiness).unwrap(),
        json!({"ready":false})
    );
    for printed in [refused.to_string(), readiness] {
        assert!(
            !secrets
                .iter()
                .any(|secret| printed.contains(secret.as_str())),
            "a custody refusal printed a key or a key commitment"
        );
    }

    // A router on the runtime file apply registered admits the same start.
    let (rotated_origin, rotated_server) = serve_runtime(&rotated, &rotated_flows).await;
    probe_service_readiness(&http, &rotated_origin, std::time::Duration::from_secs(10))
        .await
        .unwrap_or_else(|diagnostic| panic!("rotated router was not ready: {diagnostic}"));
    let (status, body) = start_run(
        &http,
        &rotated_origin,
        &producer,
        "custody-1",
        DELAYED,
        input,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        f.run_rows(DELAYED).await["runs"].as_array().map(Vec::len),
        Some(1)
    );
    server.abort();
    rotated_server.abort();
    drop((migration, rotation));
    f.stop().await;
}

/// A service still running on the old runtime file when apply registers a
/// rotated key set dispatches nothing more. Its next worker poll is refused
/// inside the worker transaction, the confirmation that follows names
/// `state-key-custody`, and the service stops with a failure status for its
/// supervisor to restart it with the runtime file apply registered. Work that
/// came due stays pending with no attempt, and nothing the service prints
/// names a key or a key commitment.
#[tokio::test]
async fn a_rotated_key_set_stops_a_service_on_the_old_runtime_file_before_it_dispatches() {
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };
    let mut f = TwoFlowFixture::start().await;
    // A read attempt would first exchange a token here.
    let token = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&token)
        .await;
    f.doc["connections"]["applications"]["authorization"]["tokenEndpoint"] =
        json!(format!("{}/token", token.uri()));
    let port = next_service_port();
    let origin = format!("http://127.0.0.1:{port}");
    f.doc["deployment"]["listener"]["bind"] = json!(format!("127.0.0.1:{port}"));
    let delayed = f.pin(&f.delayed_project, "delayed");
    let audit = f.doc["deployment"]["auditFile"].clone();
    f.doc["deployment"]["auditFile"] = json!(f.root_path.join("service-audit.jsonl"));
    let (service_path, _, _) = f.runtime("service.yaml", json!([delayed.clone()]));
    f.doc["deployment"]["auditFile"] = audit;
    let (_, runtime, workflows) = f.runtime("delayed.yaml", json!([delayed.clone()]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    // The service polls once as it starts and then every five seconds, so no
    // poll is in flight while the rotation is applied and the admitted work
    // comes due: the next poll finds both.
    let mut child = ServiceProcess(
        std::process::Command::new(env!("CARGO_BIN_EXE_coordinator"))
            .arg("--runtime-config")
            .arg(&service_path)
            .args(["--poll-ms", "5000"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut lines = stderr_lines(&mut child);
    let mut seen = Vec::new();
    let http = registry_platform_httputil::reqwest_client();
    await_service_start(&mut lines, &mut seen).await;
    probe_service_readiness(&http, &origin, std::time::Duration::from_secs(10))
        .await
        .unwrap_or_else(|diagnostic| panic!("service was not ready: {diagnostic}"));
    assert_service_running(&mut child, &mut lines, &mut seen).await;
    let (status, body) = start_run(
        &http,
        &origin,
        &f.token("producer-a", "owner-a", "coordinator:start"),
        "custody-1",
        DELAYED,
        json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let run = Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap();

    f.rotate_state_keys();
    // The first apply still holds its audit file's single-writer lock.
    f.doc["deployment"]["auditFile"] = json!(f.root_path.join("rotated-audit.jsonl"));
    let (_, rotated, rotated_flows) = f.runtime("rotated.yaml", json!([delayed]));
    let rotation = deployment::open_ctl(&rotated, true).await.unwrap();
    deployment::apply(&rotation, &rotated, &rotated_flows, &[], None)
        .await
        .unwrap();
    f.admin
        .execute(
            &format!(
                "UPDATE {}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1",
                f.namespace
            ),
            &[&run],
        )
        .await
        .unwrap();
    await_line(&mut lines, &mut seen, "state-key-custody").await;
    assert!(!await_service_exit(&mut child).await.success());
    while let Some(line) = lines.recv().await {
        seen.push(line);
    }
    let refused_poll = seen
        .iter()
        .position(|line| line.contains("worker-unavailable"));
    let stopped = seen
        .iter()
        .position(|line| line.starts_with("state-key-custody"));
    assert!(
        matches!((refused_poll, stopped), (Some(poll), Some(stop)) if poll < stop),
        "the worker transaction refuses the changed custody, then the confirmation stops the service: {seen:#?}"
    );
    assert!(
        !seen.iter().any(|line| line.contains("worker loop resumed")),
        "no poll succeeds under changed key custody: {seen:#?}"
    );
    assert!(
        token.received_requests().await.unwrap().is_empty(),
        "no step was executed"
    );
    let jobs: Vec<(String, i16, bool)> = f
        .admin
        .query(
            &format!(
                "SELECT state, attempt, lease_token IS NULL FROM {}.jobs WHERE run_id=$1",
                f.namespace
            ),
            &[&run],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    assert_eq!(jobs, [("pending".to_owned(), 0, true)]);
    let secrets = f.custody_secrets().await;
    assert!(
        !seen
            .iter()
            .any(|line| secrets.iter().any(|secret| line.contains(secret.as_str()))),
        "the service printed a key or a key commitment"
    );
    drop((migration, rotation));
    f.stop().await;
}

/// SIGTERM stops the service the way an orchestrator stops it: the worker
/// finishes the attempt it holds, leases nothing more, and the process exits 0
/// with no lease left behind.
#[tokio::test]
async fn a_terminated_service_finishes_the_attempt_in_flight_and_leases_nothing_more() {
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };
    let mut f = TwoFlowFixture::start().await;
    // The token exchange of each read attempt answers slowly, so the stop
    // arrives while one attempt is in flight. The other run is due as well and
    // waits for the one call that the connection allows.
    f.doc["connections"]["applications"]["maximumConcurrentCalls"] = json!(1);
    let token = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(503).set_delay(std::time::Duration::from_millis(1_500)))
        .mount(&token)
        .await;
    f.doc["connections"]["applications"]["authorization"]["tokenEndpoint"] =
        json!(format!("{}/token", token.uri()));
    let port = next_service_port();
    let origin = format!("http://127.0.0.1:{port}");
    f.doc["deployment"]["listener"]["bind"] = json!(format!("127.0.0.1:{port}"));
    let delayed = f.pin(&f.delayed_project, "delayed");
    let audit = f.doc["deployment"]["auditFile"].clone();
    f.doc["deployment"]["auditFile"] = json!(f.root_path.join("service-audit.jsonl"));
    let (service_path, _, _) = f.runtime("service.yaml", json!([delayed.clone()]));
    f.doc["deployment"]["auditFile"] = audit;
    let (_, runtime, workflows) = f.runtime("delayed.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let http = registry_platform_httputil::reqwest_client();
    let mut child = spawn_service(&service_path, false);
    let mut lines = stderr_lines(&mut child);
    let mut seen = Vec::new();
    await_service_start(&mut lines, &mut seen).await;
    probe_service_readiness(&http, &origin, std::time::Duration::from_secs(10))
        .await
        .unwrap_or_else(|diagnostic| panic!("service was not ready: {diagnostic}"));
    assert_service_running(&mut child, &mut lines, &mut seen).await;
    let producer = f.token("producer-a", "owner-a", "coordinator:start");
    for (key, application) in [
        ("terminate-1", "00000000-0000-4000-8000-000000000001"),
        ("terminate-2", "00000000-0000-4000-8000-000000000002"),
    ] {
        let (status, body) = start_run(
            &http,
            &origin,
            &producer,
            key,
            DELAYED,
            json!({"applicationId": application, "sendAfter": (Utc::now() - chrono::Duration::minutes(1)).to_rfc3339()}),
        )
        .await;
        assert_eq!(status, 200, "{body}");
    }
    let requested = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            if !token.received_requests().await.unwrap().is_empty() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(requested.is_ok(), "no read attempt started");

    assert!(std::process::Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status()
        .unwrap()
        .success());
    let status = await_service_exit(&mut child).await;
    while let Some(line) = lines.recv().await {
        seen.push(line);
    }
    assert!(status.success(), "{status:?}: {seen:#?}");
    assert!(
        seen.iter().any(|line| line.contains("\"stopped\"")),
        "the service reports a clean stop: {seen:#?}"
    );
    assert_eq!(
        token.received_requests().await.unwrap().len(),
        1,
        "no attempt starts after the stop"
    );
    let rows = f
        .admin
        .query(
            &format!(
                "SELECT state, attempt, lease_token IS NULL FROM {}.jobs WHERE step='read-application' ORDER BY attempt DESC",
                f.namespace
            ),
            &[],
        )
        .await
        .unwrap();
    let jobs: Vec<(String, i16, bool)> = rows
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    assert!(
        matches!(jobs.first(), Some((state, 1, true)) if state != "leased"),
        "the attempt in flight finished and released its lease: {jobs:?}"
    );
    assert!(
        jobs.iter().skip(1).all(|(_, attempt, _)| *attempt == 0),
        "no further attempt was leased: {jobs:?}"
    );
    drop(migration);
    f.stop().await;
}

/// Scrape the metrics socket, holding it to the exposition media type and to
/// no caching, and return the body.
async fn scrape_metrics(http: &reqwest::Client, origin: &str) -> String {
    let response = http.get(format!("{origin}/metrics")).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let header = |name: reqwest::header::HeaderName| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    assert_eq!(
        header(reqwest::header::CONTENT_TYPE).as_deref(),
        Some("text/plain; version=0.0.4")
    );
    assert_eq!(
        header(reqwest::header::CACHE_CONTROL).as_deref(),
        Some("no-store")
    );
    response.text().await.unwrap()
}

/// The value of one exact series in a scrape, or `None` when it has no sample.
fn sample(body: &str, series: &str) -> Option<u64> {
    body.lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
}

/// The stop waits for the longest call of the runtime file and not only for the
/// time that a product needs. Three answers that come after more than 15 seconds
/// are recorded, and the process then ends by itself.
#[tokio::test]
async fn a_terminated_service_records_the_answers_of_long_calls() {
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };
    let answer_after = std::time::Duration::from_secs(17);
    let mut f = TwoFlowFixture::start().await;
    let outside = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"access_token": "synthetic", "token_type": "Bearer", "expires_in": 300}),
        ))
        .mount(&outside)
        .await;
    Mock::given(method("POST"))
        .and(path("/bills"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"billId": "bill-7"}))
                .set_delay(answer_after),
        )
        .mount(&outside)
        .await;
    let mut authorization = f.doc["connections"]["applications"]["authorization"].clone();
    authorization["tokenEndpoint"] = json!(format!("{}/token", outside.uri()));
    f.doc["connections"]["payments"] = json!({
        "type": "external-http",
        "baseUrl": outside.uri(),
        "paths": ["bills/status"],
        "commandPath": "bills",
        "attemptTimeoutMilliseconds": 20_000,
        "maximumConcurrentCalls": 3,
        "authorization": authorization,
        "responseSchema": {"type": "object", "required": ["status", "body"]},
    });
    let port = next_service_port();
    let origin = format!("http://127.0.0.1:{port}");
    f.doc["deployment"]["listener"]["bind"] = json!(format!("127.0.0.1:{port}"));
    let project =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/external-command");
    let bills = f.pin(&project, "bills");
    let audit = f.doc["deployment"]["auditFile"].clone();
    f.doc["deployment"]["auditFile"] = json!(f.root_path.join("service-audit.jsonl"));
    let (service_path, _, _) = f.runtime("service.yaml", json!([bills.clone()]));
    f.doc["deployment"]["auditFile"] = audit;
    let (_, runtime, workflows) = f.runtime("bills.yaml", json!([bills]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let http = registry_platform_httputil::reqwest_client();
    let mut child = spawn_service(&service_path, false);
    let mut lines = stderr_lines(&mut child);
    let mut seen = Vec::new();
    await_service_start(&mut lines, &mut seen).await;
    probe_service_readiness(&http, &origin, std::time::Duration::from_secs(10))
        .await
        .unwrap_or_else(|diagnostic| panic!("service was not ready: {diagnostic}"));
    assert_service_running(&mut child, &mut lines, &mut seen).await;
    let producer = f.token("producer-wide", "owner-wide", "coordinator:start");
    for case in ["application-1", "application-2", "application-3"] {
        let (status, body) = start_run(
            &http,
            &origin,
            &producer,
            case,
            "fee-bill",
            json!({"applicationId": case, "amount": 2500}),
        )
        .await;
        assert_eq!(status, 200, "{body}");
    }
    let sent = || async {
        let requests = outside.received_requests().await.unwrap();
        requests
            .iter()
            .filter(|request| request.url.path() == "/bills")
            .count()
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while sent().await < 3 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("three calls are out");

    let stopped = std::time::Instant::now();
    assert!(std::process::Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status()
        .unwrap()
        .success());
    let status = await_service_exit_within(&mut child, std::time::Duration::from_secs(35)).await;
    assert!(
        stopped.elapsed() > std::time::Duration::from_secs(15),
        "the service left its calls: {:?}",
        stopped.elapsed()
    );
    while let Some(line) = lines.recv().await {
        seen.push(line);
    }
    assert!(status.success(), "{status:?}: {seen:#?}");
    assert_eq!(sent().await, 3, "no call goes out after the stop");
    let steps: Vec<(String, i16, bool, bool)> = f
        .admin
        .query(
            &format!(
                "SELECT state, attempt, uncertain, lease_token IS NULL FROM {}.jobs WHERE step='create'",
                f.namespace
            ),
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
        .collect();
    assert_eq!(steps, vec![("delivered".to_owned(), 1, false, true); 3]);
    drop(migration);
    f.stop().await;
}

/// The operator reads the closed series on the metrics socket only. Refusals
/// and admissions move them, and a store the service cannot read leaves the
/// dispatch gauge without samples rather than reporting an empty queue.
#[tokio::test]
async fn the_metrics_listener_counts_closed_series_and_leaves_the_gauge_stale_in_an_outage() {
    let mut f = TwoFlowFixture::start().await;
    let [port, metrics_port] = [next_service_port(), next_service_port()];
    let origin = format!("http://127.0.0.1:{port}");
    let metrics_origin = format!("http://127.0.0.1:{metrics_port}");
    f.doc["deployment"]["listener"]["bind"] = json!(format!("127.0.0.1:{port}"));
    f.doc["deployment"]["metricsListener"] = json!({"bind": format!("127.0.0.1:{metrics_port}")});
    let delayed = f.pin(&f.delayed_project, "delayed");
    let audit = f.doc["deployment"]["auditFile"].clone();
    f.doc["deployment"]["auditFile"] = json!(f.root_path.join("service-audit.jsonl"));
    let (service_path, _, _) = f.runtime("service.yaml", json!([delayed.clone()]));
    f.doc["deployment"]["auditFile"] = audit;
    let (_, runtime, workflows) = f.runtime("delayed.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let http = registry_platform_httputil::reqwest_client();
    let mut child = spawn_service(&service_path, false);
    let mut lines = stderr_lines(&mut child);
    let mut seen = Vec::new();
    await_service_start(&mut lines, &mut seen).await;
    assert!(
        seen.last().unwrap().contains("\"metrics_listener\":true"),
        "{seen:#?}"
    );
    probe_service_readiness(&http, &origin, std::time::Duration::from_secs(10))
        .await
        .unwrap_or_else(|diagnostic| panic!("service was not ready: {diagnostic}"));
    assert_service_running(&mut child, &mut lines, &mut seen).await;

    let body = scrape_metrics(&http, &metrics_origin).await;
    assert_eq!(sample(&body, "coordinator_runs_admitted_total"), Some(0));
    for state in ["pending", "leased", "unknown"] {
        assert_eq!(
            sample(
                &body,
                &format!("coordinator_dispatch_jobs{{state=\"{state}\"}}")
            ),
            Some(0),
            "{body}"
        );
    }
    // The served store knows the connections of the runtime file, which also
    // decide how long an attempt may last.
    assert_eq!(
        sample(
            &body,
            "coordinator_connection_running_steps{connection=\"applications\"}"
        ),
        Some(0),
        "{body}"
    );
    // The public listener serves no metrics route.
    assert_eq!(
        http.get(format!("{origin}/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    // A malformed bearer and a verified token no policy admits are both
    // refused before a caller is resolved, each under its own reason.
    let malformed = http
        .get(format!("{origin}/v1/runs?limit=10"))
        .bearer_auth("not-a-token")
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status(), 401);
    let unadmitted = http
        .get(format!("{origin}/v1/runs?limit=10"))
        .bearer_auth(f.token("producer-a", "owner-a", "coordinator:other"))
        .send()
        .await
        .unwrap();
    assert_eq!(unadmitted.status(), 403);
    // A verified client whose subject its policy does not list.
    let unlisted = http
        .get(format!("{origin}/v1/runs?limit=10"))
        .bearer_auth(f.token("producer-a", "unlisted-subject", "coordinator:start"))
        .send()
        .await
        .unwrap();
    assert_eq!(unlisted.status(), 403);
    let application = "00000000-0000-4000-8000-0000000000aa";
    let (status, run) = start_run(
        &http,
        &origin,
        &f.token("producer-a", "owner-a", "coordinator:start"),
        "metrics-1",
        DELAYED,
        json!({"applicationId": application, "sendAfter": (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339()}),
    )
    .await;
    assert_eq!(status, 200, "{run}");
    let run_id = run["runId"].as_str().unwrap().to_owned();
    let body = scrape_metrics(&http, &metrics_origin).await;
    for (series, expected) in [
        (
            "coordinator_authentication_refusals_total{reason=\"refused\"}",
            1,
        ),
        (
            "coordinator_authentication_refusals_total{reason=\"policy\"}",
            2,
        ),
        (
            "coordinator_authentication_refusals_total{reason=\"unavailable\"}",
            0,
        ),
        // The request counter names the failed check of each refusal.
        (
            "coordinator_request_refusals_total{check=\"credential-malformed\"}",
            1,
        ),
        ("coordinator_request_refusals_total{check=\"scope\"}", 1),
        (
            "coordinator_request_refusals_total{check=\"access-profile\"}",
            1,
        ),
        ("coordinator_runs_admitted_total", 1),
        ("coordinator_dispatch_jobs{state=\"pending\"}", 1),
    ] {
        assert_eq!(sample(&body, series), Some(expected), "{series}: {body}");
    }
    for caller_text in [
        DELAYED,
        run_id.as_str(),
        application,
        "owner-a",
        "producer-a",
        "unlisted-subject",
    ] {
        assert!(
            !body.contains(caller_text),
            "{caller_text} labelled: {body}"
        );
    }

    // Refuse the runtime role new sessions and end the ones it holds.
    f.disconnect_runtime_role().await;
    let body = scrape_metrics(&http, &metrics_origin).await;
    assert!(
        !body.contains("coordinator_dispatch_jobs{"),
        "an unreadable queue has no samples, never zero: {body}"
    );
    assert!(body.contains("# TYPE coordinator_dispatch_jobs gauge"));
    assert_eq!(sample(&body, "coordinator_runs_admitted_total"), Some(1));
    await_line(&mut lines, &mut seen, "a scrape-time read failed").await;
    let failure = seen.last().unwrap();
    assert!(
        failure.contains("\"sample\":\"dispatch-queue\"") && failure.contains("\"class\":\"pool\""),
        "the failure is logged by its read and error class: {seen:#?}"
    );
    assert_eq!(
        sample(
            &body,
            "coordinator_metrics_sample_failures_total{sample=\"dispatch-queue\"}"
        ),
        Some(1),
        "the failed read is counted once: {body}"
    );

    f.admin
        .batch_execute(&format!("ALTER ROLE {} LOGIN", f.role))
        .await
        .unwrap();
    let sampled = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            let body = scrape_metrics(&http, &metrics_origin).await;
            if sample(&body, "coordinator_dispatch_jobs{state=\"pending\"}") == Some(1) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(sampled.is_ok(), "the gauge did not return with the store");

    stop_service(&mut child).await;
    while let Some(line) = lines.recv().await {
        seen.push(line);
    }
    for caller_text in ["not-a-token", application, run_id.as_str()] {
        assert!(
            !seen.iter().any(|line| line.contains(caller_text)),
            "{caller_text} logged: {seen:#?}"
        );
    }
    drop(migration);
    f.stop().await;
}

/// The reference of a case is in the answers to the operators of its workflow
/// and nowhere else: not with the requester, in another workflow, the counts,
/// the diagnosis, the metrics, the service log, a refusal or the journal.
#[tokio::test]
async fn a_case_reference_reaches_only_the_operators_of_its_workflow() {
    const HEADER: &str = "Registry-Case-Reference";
    const REFERENCE: &str = "AP-2026-00017";
    let mut f = TwoFlowFixture::start().await;
    let source = f.delayed_project.join("workflow.yaml");
    let project = fs::read_to_string(&source).unwrap();
    let field = "      sendAfter:\n        type: string\n        format: date-time\n";
    let start = "workflow:\n  input:\n    typeRef: workflow-input\n";
    assert_eq!(
        (
            project.matches(field).count(),
            project.matches(start).count()
        ),
        (1, 1)
    );
    let project = project
        .replace(field, &format!("{field}      number:\n        type: string\n        pattern: '^[A-Z]{{2}}-'\n        maxLength: 20\n"))
        .replace(start, &format!("{start}  caseReference:\n    path: /number\n    label: Application number\n"));
    fs::write(&source, project).unwrap();

    let [port, metrics_port] = [next_service_port(), next_service_port()];
    let origin = format!("http://127.0.0.1:{port}");
    f.doc["deployment"]["listener"]["bind"] = json!(format!("127.0.0.1:{port}"));
    f.doc["deployment"]["metricsListener"] = json!({"bind": format!("127.0.0.1:{metrics_port}")});
    let delayed = f.pin(&f.delayed_project, "delayed");
    let governed = f.pin(&TwoFlowFixture::governed_project(), "governed");
    let audit = f.doc["deployment"]["auditFile"].clone();
    let journal = f.root_path.join("service-audit.jsonl");
    f.doc["deployment"]["auditFile"] = json!(journal);
    let (service_path, _, _) =
        f.runtime("service.yaml", json!([delayed.clone(), governed.clone()]));
    f.doc["deployment"]["auditFile"] = audit;
    let (_, runtime, workflows) = f.runtime("both.yaml", json!([delayed, governed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let http = registry_platform_httputil::reqwest_client();
    let mut child = spawn_service(&service_path, false);
    let mut lines = stderr_lines(&mut child);
    let mut seen = Vec::new();
    await_service_start(&mut lines, &mut seen).await;
    probe_service_readiness(&http, &origin, std::time::Duration::from_secs(10))
        .await
        .unwrap_or_else(|diagnostic| panic!("service was not ready: {diagnostic}"));

    let requester = f.token("producer-a", "owner-a", "coordinator:start");
    let operator = f.token("operator-a", "operator-a", "coordinator:operate");
    let of_both = f.token("operator", "operator", "coordinator:operate");
    let elsewhere = f.token(
        "deployment-operator",
        "deployment-operator",
        "coordinator:operate",
    );
    let send_after = (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339();
    let application = "00000000-0000-4000-8000-000000000001";
    let mut runs = vec![];
    for (key, number) in [("fits", REFERENCE), ("does-not-fit", "AP-Ada Lovelace")] {
        let (status, run) = start_run(
            &http,
            &origin,
            &requester,
            key,
            DELAYED,
            json!({"applicationId": application, "sendAfter": send_after, "number": number}),
        )
        .await;
        assert_eq!(
            status, 200,
            "a start is never refused for its reference: {run}"
        );
        assert_eq!(run["caseReference"], Value::Null, "{run}");
        runs.push(run["runId"].as_str().unwrap().to_owned());
    }
    let [run, unfit] = runs.try_into().unwrap();

    let answer = async |credential: &str, path: &str, search: &[&[u8]]| {
        let mut request = http.get(format!("{origin}{path}")).bearer_auth(credential);
        for value in search {
            request = request.header(HEADER, *value);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.json::<Value>().await.unwrap())
    };
    let label = "Application number";
    for (credential, shown, unshown) in [
        (
            &operator,
            json!({"label": label, "value": REFERENCE}),
            json!({"label": label, "value": null}),
        ),
        (&requester, Value::Null, Value::Null),
    ] {
        for (run, expected) in [(&run, &shown), (&unfit, &unshown)] {
            let (_, status) = answer(credential, &format!("/v1/runs/{run}"), &[]).await;
            assert_eq!(&status["caseReference"], expected);
        }
        let (_, list) = answer(credential, "/v1/runs", &[]).await;
        let listed: Vec<_> = list["runs"].as_array().unwrap().iter().collect();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().any(|run| run["caseReference"] == shown));
    }
    let (_, inspection) = answer(&operator, &format!("/v1/runs/{run}/inspect"), &[]).await;
    assert_eq!(inspection["run"]["caseReference"]["value"], REFERENCE);

    for credential in [&operator, &of_both] {
        let (status, found) = answer(credential, "/v1/runs", &[REFERENCE.as_bytes()]).await;
        assert_eq!(status, 200, "{found}");
        assert_eq!(found["runs"].as_array().unwrap().len(), 1);
        assert_eq!(found["runs"][0]["runId"], json!(run));
    }
    let nothing = json!({"runs": []});
    for (credential, path, search) in [
        (&elsewhere, "/v1/runs", REFERENCE),
        (&operator, "/v1/runs", "AP-2026-0001"),
        (
            &of_both,
            "/v1/runs?workflow=governed-action-follow-up",
            REFERENCE,
        ),
    ] {
        assert_eq!(
            answer(credential, path, &[search.as_bytes()]).await,
            (200, nothing.clone())
        );
    }
    let (status, refusal) = answer(&requester, "/v1/runs", &[REFERENCE.as_bytes()]).await;
    assert_eq!(
        (status, &refusal["code"]),
        (403, &json!("operation.not-authorized"))
    );

    let lists = || {
        audit_entries_for_action(&journal, "list", false)
            .unwrap()
            .len()
    };
    let before = lists();
    let too_long = "9".repeat(65);
    for search in [
        &[REFERENCE.as_bytes(), REFERENCE.as_bytes()][..],
        &[REFERENCE.as_bytes(), b"AP-2"],
        &[too_long.as_bytes()],
        &[b""],
        &[b"AP 17"],
        &["Zoé".as_bytes()],
    ] {
        let (status, refusal) = answer(&operator, "/v1/runs", search).await;
        assert_eq!((status, &refusal["code"]), (400, &json!("request.invalid")));
        let text = refusal.to_string();
        assert!(text.contains(HEADER) && text.contains("1 to 64"), "{text}");
        for value in [REFERENCE, "AP-2", "AP 17", "Zo", "999"] {
            assert!(!text.contains(value), "{text}");
        }
    }
    let in_the_address = format!("/v1/runs?caseReference={REFERENCE}");
    let (status, _) = answer(&operator, &in_the_address, &[]).await;
    assert_eq!(status, 400);
    assert_eq!(
        lists(),
        before,
        "a malformed search is refused before it is one"
    );

    let mut elsewhere_read =
        vec![scrape_metrics(&http, &format!("http://127.0.0.1:{metrics_port}")).await];
    for path in ["/v1/run-counts", "/v1/doctor"] {
        let (status, body) = answer(&of_both, path, &[]).await;
        assert_eq!(status, 200, "{path}: {body}");
        elsewhere_read.push(body.to_string());
    }
    let (_, history) = answer(&operator, &format!("/v1/runs/{run}/history"), &[]).await;
    elsewhere_read.push(history.to_string());

    stop_service(&mut child).await;
    while let Some(line) = lines.recv().await {
        seen.push(line);
    }
    elsewhere_read.push(seen.concat());
    elsewhere_read.push(fs::read_to_string(&journal).unwrap());
    for text in &elsewhere_read {
        for value in [REFERENCE, "AP-2026-0001", "Ada Lovelace"] {
            assert!(!text.contains(value), "{text}");
        }
    }
    let searches = audit_entries_for_action(&journal, "list", false).unwrap();
    let searches = searches
        .iter()
        .filter(|entry| entry["record"].get("caseReferenceRef").is_some());
    assert_eq!(
        searches.count(),
        6,
        "five answered searches and one refused"
    );
    drop(migration);
    f.stop().await;
}

#[path = "support/own_database.rs"]
#[allow(dead_code)]
mod own_database;

/// Without one of these functions Coordinator could send no command, so `apply`
/// and the start name it before anything is served.
#[tokio::test]
async fn a_server_that_keeps_a_needed_function_back_is_refused_by_name() {
    let own = own_database::OwnDatabase::create().await;
    let f = TwoFlowFixture::start_in(own.url.clone()).await;
    let pin = f.pin(&f.delayed_project, "delayed");
    let (path, _, _) = f.runtime("runtime.yaml", json!([pin]));
    let function = "FUNCTION pg_catalog.pg_control_system()";
    let refused = |command: &[&str]| {
        let answer = local_cli_args(&path, command, false);
        let action = answer["diagnostics"][0]["suggestedAction"].as_str();
        assert!(
            action.unwrap().contains("pg_catalog.pg_control_system()"),
            "{command:?}: {answer}"
        );
    };
    f.admin
        .batch_execute(&format!("REVOKE EXECUTE ON {function} FROM PUBLIC"))
        .await
        .unwrap();
    refused(&["apply", "--initial-only"]);
    f.admin
        .batch_execute(&format!("GRANT EXECUTE ON {function} TO {}", f.role))
        .await
        .unwrap();
    local_cli_args(&path, &["apply", "--initial-only"], true);
    local_cli(&path, "deployment-status", true);

    f.admin
        .batch_execute(&format!("REVOKE EXECUTE ON {function} FROM {}", f.role))
        .await
        .unwrap();
    refused(&["apply"]);
    refused(&["deployment-status"]);
    let mut child = spawn_service(&path, false);
    assert!(!await_service_exit(&mut child).await.success());
    let mut stderr = String::new();
    std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut stderr).unwrap();
    assert!(stderr.contains("pg_control_system()"), "{stderr}");
    f.stop().await;
    own.drop().await;
}

/// The service itself writes the line once, before it serves.
#[tokio::test]
async fn a_start_warns_when_the_last_command_came_from_another_database() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use registry_platform_crypto::sealed_value::{seal, Context};
    let f = TwoFlowFixture::start().await;
    let pin = f.pin(&f.delayed_project, "delayed");
    let (path, runtime, flows) = f.runtime("runtime.yaml", json!([pin]));
    local_cli_args(&path, &["apply", "--initial-only"], true);
    let store = deployment::open(&runtime, false).await.unwrap();
    let flow = &flows.get(DELAYED).unwrap().definition;
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001",
        "sendAfter":(Utc::now() + chrono::Duration::minutes(20)).to_rfc3339()});
    let binding = runtime.binding_digest_for(&flow.workflow).unwrap();
    let run = store
        .admit(flow, input, "producer", "first", &binding)
        .await
        .unwrap();
    drop(store);
    let step: String = f
        .admin
        .query_one(
            &format!("SELECT step FROM {}.jobs WHERE run_id=$1", f.namespace),
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    let record = json!({"version":1,"firstSentAt":Utc::now(),"database":"another one"});
    let context = Context {
        domain: "registry-coordinator/state/v1",
        scope: &["two-flow-test", &run.to_string(), "sent", &step],
        key_version: 1,
    };
    let sealed = seal(&[81; 32], &context, &serde_json::to_vec(&record).unwrap()).unwrap();
    f.admin
        .execute(
            &format!("UPDATE {}.jobs SET sent=$2 WHERE run_id=$1", f.namespace),
            &[
                &run,
                &json!({"sealedCoordinatorV1":STANDARD.encode(sealed)}),
            ],
        )
        .await
        .unwrap();

    let mut child = spawn_service(&path, false);
    let mut lines = stderr_lines(&mut child);
    let mut before_serving = Vec::new();
    await_service_start(&mut lines, &mut before_serving).await;
    let warned = before_serving
        .iter()
        .filter(|line| line.contains("The last command was sent from another database."))
        .count();
    assert_eq!(warned, 1, "{before_serving:?}");
    stop_service(&mut child).await;
    f.stop().await;
}

#[path = "support/postgres_tool.rs"]
mod postgres_tool;

#[path = "support/database_clock.rs"]
mod database_clock;

/// This also tests PostgreSQL's backup tooling, so it is run explicitly with a
/// client matching the disposable server, using scripts/test-restore.sh.
#[tokio::test]
#[ignore = "requires matching pg_dump and psql; run products/coordinator/scripts/test-restore.sh"]
async fn restoring_a_two_flow_backup_keeps_every_flow_and_its_runs() {
    use registry_coordinator::store::Actor;
    let dump_tool = std::env::var("COORDINATOR_PG_DUMP").unwrap_or_else(|_| "pg_dump".into());
    let psql_tool = std::env::var("COORDINATOR_PSQL").unwrap_or_else(|_| "psql".into());
    let f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "delayed");
    let governed = f.pin(&TwoFlowFixture::governed_project(), "governed");
    let (_, runtime, workflows) = f.runtime("both.yaml", json!([delayed, governed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    drop(migration);
    let store = deployment::open(&runtime, false).await.unwrap();
    let owner = Actor {
        issuer: f.issuer.issuer().to_owned(),
        subject: "owner".into(),
        client_id: "producer-wide".into(),
        operator: false,
    };
    let mut runs = Vec::new();
    for (flow, input) in [
        (
            DELAYED,
            json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()}),
        ),
        (
            GOVERNED,
            json!({"applicationId":"00000000-0000-4000-8000-000000000002"}),
        ),
    ] {
        let package = workflows.get(flow).unwrap();
        let binding = runtime
            .binding_digest_for(&package.definition.workflow)
            .unwrap();
        runs.push(
            store
                .admit_owned(&package.definition, input, &owner, flow, &binding)
                .await
                .unwrap(),
        );
    }
    let active_before = f.active_flows().await;
    let delayed_before = f.run_rows(DELAYED).await;
    let governed_before = f.run_rows(GOVERNED).await;
    let backup = f.root_path.join("two-flow.sql");
    let dump = postgres_tool::command(&dump_tool, &f.database)
        .args([
            "--no-password",
            "--no-owner",
            "--no-acl",
            "--schema",
            &f.namespace,
            "--file",
        ])
        .arg(&backup)
        .output()
        .expect("start matching pg_dump");
    assert!(dump.status.success(), "isolated namespace backup failed");
    drop(store);
    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.namespace))
        .await
        .unwrap();
    let restore = postgres_tool::command(&psql_tool, &f.database)
        .args([
            "--no-password",
            "--no-psqlrc",
            "--set",
            "ON_ERROR_STOP=1",
            "--file",
        ])
        .arg(&backup)
        .output()
        .expect("start matching psql");
    assert!(
        restore.status.success(),
        "isolated namespace restore failed"
    );
    assert_eq!(f.active_flows().await, active_before);
    assert_eq!(f.run_rows(DELAYED).await, delayed_before);
    assert_eq!(f.run_rows(GOVERNED).await, governed_before);
    // The dump carries no grants; applying the same retained packages again
    // restores them without changing either flow.
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    let applied = deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    assert_eq!(
        changes(&applied),
        pairs(&[(DELAYED, "unchanged"), (GOVERNED, "unchanged")])
    );
    drop(migration);
    let restored = deployment::open(&runtime, false).await.unwrap();
    deployment::check(&restored, &runtime, workflows.digest())
        .await
        .unwrap();
    for (run, flow) in runs.iter().zip([DELAYED, GOVERNED]) {
        let status = restored.status_owned(*run, &owner).await.unwrap();
        assert_eq!(status.workflow, flow);
        assert_eq!(status.state, "running");
    }
    f.stop().await;
}

#[tokio::test]
#[ignore = "requires built Node/Python bindings, TypeScript compiler, and Pyright"]
async fn generated_typed_clients_start_get_and_cancel_real_runs() {
    generated_typed_client_journeys(&["delayed-follow-up", "external-job", "standalone-review"])
        .await;
}

#[tokio::test]
#[ignore = "requires built Node/Python bindings, TypeScript compiler, and Pyright"]
async fn generated_external_job_clients_read_a_successful_terminal_outcome() {
    generated_typed_client_journeys(&["external-job"]).await;
}

async fn generated_typed_client_journeys(projects: &[&str]) {
    use registry_coordinator::sdk::{generate, Language};
    use wiremock::{
        matchers::{method, path, query_param},
        Mock, MockServer, ResponseTemplate,
    };
    let repository = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let examples = repository.join("products/coordinator/examples");
    for &workflow in projects {
        let mut f = TwoFlowFixture::start().await;
        let project = if workflow == DELAYED {
            f.delayed_project.clone()
        } else {
            examples.join(workflow)
        };
        let jobs = if workflow == "external-job" {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/jobs/status"))
                .and(query_param("id", "sdk-synthetic-job"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "jobId":"sdk-synthetic-job", "state":"succeeded"
                })))
                .expect(2)
                .mount(&server)
                .await;
            Some(server)
        } else {
            None
        };
        if workflow == "external-job" {
            let external =
                RuntimeConfig::load(&examples.join("external-job/runtime.yaml")).unwrap();
            f.doc["connections"]["jobs"] =
                serde_json::to_value(&external.connections["jobs"]).unwrap();
            f.doc["connections"]["jobs"]["baseUrl"] = json!(jobs.as_ref().unwrap().uri());
        }
        if workflow == "standalone-review" {
            let authorization = f.doc["connections"]["applications"]["authorization"].clone();
            f.doc["connections"]["review"] = json!({
                "type":"casework-review-producer", "baseUrl":"http://127.0.0.1:9011",
                "profile":"coordinator-producer", "producer":"coordinator", "authorization":authorization
            });
        }
        let pin = f.pin(&project, "sdk-package");
        let (_, runtime, workflows) = f.runtime("sdk-runtime.yaml", json!([pin]));
        let migration = deployment::open_ctl(&runtime, true).await.unwrap();
        deployment::apply(&migration, &runtime, &workflows, &[], None)
            .await
            .unwrap();
        drop(migration);
        let definition = &workflows.get(workflow).unwrap().definition;
        let input = match workflow {
            "delayed-follow-up" => {
                json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()})
            }
            "external-job" => json!({"jobId":"sdk-synthetic-job"}),
            "standalone-review" => serde_json::from_slice(
                &fs::read(examples.join(workflow).join("input.json")).unwrap(),
            )
            .unwrap(),
            _ => unreachable!(),
        };
        let directory = f.root_path.join("sdk");
        fs::create_dir(&directory).unwrap();
        fs::write(
            directory.join("workflow.ts"),
            generate(definition, Language::Typescript).unwrap(),
        )
        .unwrap();
        fs::write(
            directory.join("workflow.py"),
            generate(definition, Language::Python).unwrap(),
        )
        .unwrap();
        fs::write(directory.join("typed-input.ts"), format!(
        "import type {{ Input, Outcome }} from './workflow';\nconst input: Input = {};\nexport const output = (value: Outcome) => value.output;\nvoid input;\n", input
    )).unwrap();
        if workflow == "external-job" {
            let types = directory.join("typed-input.ts");
            let mut source = fs::read_to_string(&types).unwrap();
            source.push_str(r#"
export function jobId(value: Outcome): string {
  if (value.outcome === 'job-result' && value.output?.state === 'complete') return value.output.result.jobId;
  throw new Error('Expected completed external job');
}
"#);
            fs::write(types, source).unwrap();
        }
        let modules = directory.join("node_modules/@registrystack");
        fs::create_dir_all(&modules).unwrap();
        std::os::unix::fs::symlink(
            repository.join("crates/registry-coordinator-client-node"),
            modules.join("coordinator-client-native"),
        )
        .unwrap();
        let tsc = std::env::var("COORDINATOR_SDK_TSC")
            .expect("COORDINATOR_SDK_TSC names the installed TypeScript compiler");
        let compiled = std::process::Command::new(tsc)
            .args([
                "--strict",
                "--skipLibCheck",
                "false",
                "--types",
                "node",
                "--typeRoots",
            ])
            .arg(repository.join("crates/registry-coordinator-client-node/node_modules/@types"))
            .args([
                "--moduleResolution",
                "node16",
                "--module",
                "node16",
                "--target",
                "es2022",
                "--outDir",
            ])
            .arg(directory.join("js"))
            .arg(directory.join("workflow.ts"))
            .arg(directory.join("typed-input.ts"))
            .output()
            .unwrap();
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stdout)
        );
        fs::write(directory.join("node.cjs"), r#"
const assert = require('node:assert/strict');
const { WorkflowClient, workflow, workflowRevision } = require('./js/workflow.js');
const { CoordinatorClient } = require(process.env.COORDINATOR_SDK_NODE_CLIENT);
(async () => {
  const generic = new CoordinatorClient({baseUrl:process.env.COORDINATOR_SDK_ORIGIN,maximumMutationRetries:0});
  const client = new WorkflowClient(generic);
  const token = process.env.COORDINATOR_SDK_TOKEN;
  const operatorToken = process.env.COORDINATOR_SDK_OPERATOR_TOKEN;
  const contract = (await generic.workflow(token, workflow)).value;
  assert.equal(contract.workflowRevision, workflowRevision);
  if (process.env.COORDINATOR_SDK_PHASE === 'terminal') {
    const { jobId } = require('./js/typed-input.js');
    const started = await client.start(token, 'generated-typescript-terminal', JSON.parse(process.env.COORDINATOR_SDK_INPUT));
    for (let attempt = 0; attempt < 500; ++attempt) {
      const read = await client.get(token, started.status.runId);
      if (read.status.state === 'finished') {
        assert.deepEqual(read.result, {outcome:'job-result',output:{state:'complete',result:{jobId:'sdk-synthetic-job'}}});
        assert.equal(jobId(read.result), 'sdk-synthetic-job');
        return;
      }
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    throw new Error('External job did not finish');
  }
  const started = await client.start(token, 'generated-typescript', JSON.parse(process.env.COORDINATOR_SDK_INPUT));
  const read = await client.get(token, started.status.runId);
  assert.equal(read.status.runId, started.status.runId);
  assert.equal(read.status.workflowRevision, started.status.workflowRevision);
  await assert.rejects(client.cancel(operatorToken, {...read, status:{...read.status, workflowRevision:'sha256:'+'1'.repeat(64)}}, {reasonCode:'request-withdrawn',operatorReference:'SDK-WRONG-1'}), /Workflow contract mismatch/);
  assert.equal((await generic.status(token, started.status.runId)).value.cancelRequested, false);
  const cancelled = await client.cancel(operatorToken, read, {reasonCode:'request-withdrawn',operatorReference:'SDK-1'});
  assert.equal(cancelled.status.cancelRequested, true);
  assert.equal(cancelled.status.state, 'cancelled');
})().catch(() => { console.error('generated TypeScript journey failed'); process.exitCode=1; });
"#).unwrap();
        fs::write(
            directory.join("python.py"),
            r#"
import ctypes, glob, json, os, time
runtime = os.environ.get('REGISTRY_CARGO_RUNTIME_LIBRARY_PATH')
if runtime:
    ctypes.CDLL(glob.glob(runtime + '/libaws_lc_fips*_crypto.dylib')[0], mode=ctypes.RTLD_GLOBAL)
from registry_coordinator_client import CoordinatorClient
from workflow import WorkflowClient, WORKFLOW, WORKFLOW_REVISION
generic = CoordinatorClient(os.environ['COORDINATOR_SDK_ORIGIN'], maximum_mutation_retries=0)
client = WorkflowClient(generic)
token = os.environ['COORDINATOR_SDK_TOKEN']
operator_token = os.environ['COORDINATOR_SDK_OPERATOR_TOKEN']
contract = generic.workflow(token, WORKFLOW)['value']
assert contract['workflowRevision'] == WORKFLOW_REVISION
if os.environ.get('COORDINATOR_SDK_PHASE') == 'terminal':
    from typed_input import job_id
    started = client.start(token, 'generated-python-terminal', json.loads(os.environ['COORDINATOR_SDK_INPUT']))
    for attempt in range(500):
        read = client.get(token, started['status']['runId'])
        if read['status']['state'] == 'finished':
            assert read['result'] == {'outcome':'job-result','output':{'state':'complete','result':{'jobId':'sdk-synthetic-job'}}}
            assert job_id(read['result']) == 'sdk-synthetic-job'
            break
        time.sleep(0.02)
    else:
        raise AssertionError('External job did not finish')
    raise SystemExit(0)
started = client.start(token, 'generated-python', json.loads(os.environ['COORDINATOR_SDK_INPUT']))
read = client.get(token, started['status']['runId'])
assert read['status']['runId'] == started['status']['runId']
assert read['status']['workflowRevision'] == started['status']['workflowRevision']
wrong = {**read, 'status':{**read['status'], 'workflowRevision':'sha256:'+'1'*64}}
try:
    client.cancel(operator_token, wrong, {'reasonCode':'request-withdrawn','operatorReference':'SDK-WRONG-1'})
except ValueError as error:
    assert str(error) == 'Workflow contract mismatch'
else:
    raise AssertionError('wrong revision reached cancellation')
assert generic.status(token, started['status']['runId'])['value']['cancelRequested'] is False
cancelled = client.cancel(operator_token, read, {'reasonCode':'request-withdrawn','operatorReference':'SDK-1'})
assert cancelled['status']['cancelRequested'] is True
assert cancelled['status']['state'] == 'cancelled'
"#,
        )
        .unwrap();
        let python_types = directory.join("python-types/registry_coordinator_client");
        fs::create_dir_all(&python_types).unwrap();
        std::os::unix::fs::symlink(
            repository.join("crates/registry-coordinator-client-py/python/registry_coordinator_client/__init__.pyi"),
            python_types.join("__init__.pyi"),
        ).unwrap();
        fs::write(directory.join("typed_input.py"), format!(
            "from workflow import Input, Outcome\nrequest: Input = {}\ndef output(value: Outcome) -> object:\n    return value['output']\n", input
        )).unwrap();
        if workflow == "external-job" {
            let types = directory.join("typed_input.py");
            let mut source = fs::read_to_string(&types).unwrap();
            source.push_str(
                r#"
def job_id(value: Outcome) -> str:
    if value['outcome'] == 'job-result':
        output = value['output']
        if output is not None and output['state'] == 'complete':
            return output['result']['jobId']
    raise ValueError('Expected completed external job')
"#,
            );
            fs::write(types, source).unwrap();
        }
        fs::write(
            directory.join("pyrightconfig.json"),
            serde_json::to_vec(&json!({
                "typeCheckingMode":"standard", "pythonVersion":"3.11",
                "extraPaths":[directory.join("python-types")],
                "include":["workflow.py","typed_input.py"]
            }))
            .unwrap(),
        )
        .unwrap();
        let checked = std::process::Command::new("pyright")
            .arg("--project")
            .arg(directory.join("pyrightconfig.json"))
            .output()
            .unwrap();
        assert!(
            checked.status.success(),
            "{workflow}: {}",
            String::from_utf8_lossy(&checked.stdout)
        );
        // Requester starts and reads its own runs; operator cancels them.
        let credential = f.token("producer-wide", "owner-wide", "coordinator:start");
        let operator_credential = f.token("operator", "sdk-owner", "coordinator:operate");
        let state = runtime_http_state(&runtime, &workflows).await;
        let (origin, server) = serve_fixture(state.clone()).await;
        let python_root = std::env::var("COORDINATOR_SDK_PYTHON_ROOT")
            .expect("COORDINATOR_SDK_PYTHON_ROOT names the built Python module import root");
        let phases: &[&str] = if workflow == "external-job" {
            &["cancel", "terminal"]
        } else {
            &["cancel"]
        };
        for &phase in phases {
            let worker = if phase == "terminal" {
                assert!(
                    jobs.as_ref()
                        .unwrap()
                        .received_requests()
                        .await
                        .unwrap()
                        .is_empty(),
                    "cancelled admissions dispatched no product reads"
                );
                let worker = registry_coordinator::worker::Worker::new(
                    state.store.clone(),
                    state.adapters.clone(),
                );
                let (stop, mut stopped) = tokio::sync::oneshot::channel();
                let task = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = &mut stopped => break,
                            tick = worker.tick() => { tick.expect("external-job durable worker tick"); }
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                });
                Some((stop, task))
            } else {
                None
            };
            let mut completed_jobs = 0;
            for (binary, script) in [("node", "node.cjs"), ("python3", "python.py")] {
                let origin = origin.clone();
                let credential = credential.clone();
                let operator_credential = operator_credential.clone();
                let input = input.to_string();
                let directory = directory.clone();
                let python_root = python_root.clone();
                let repository = repository.to_owned();
                let output = tokio::task::spawn_blocking(move || {
                    std::process::Command::new(binary)
                        .arg(directory.join(script))
                        .env("COORDINATOR_SDK_PHASE", phase)
                        .env("COORDINATOR_SDK_ORIGIN", origin)
                        .env("COORDINATOR_SDK_TOKEN", credential)
                        .env("COORDINATOR_SDK_OPERATOR_TOKEN", operator_credential)
                        .env("COORDINATOR_SDK_INPUT", input)
                        .env(
                            "COORDINATOR_SDK_NODE_CLIENT",
                            repository.join("crates/registry-coordinator-client-node/client.js"),
                        )
                        .env("PYTHONPATH", python_root)
                        .output()
                        .unwrap()
                })
                .await
                .unwrap();
                assert!(
                    output.status.success(),
                    "{workflow} {binary}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                if let Some(jobs) = &jobs {
                    // The opening read already reports success. A cancelled
                    // admission must never reach the job provider.
                    completed_jobs += usize::from(phase == "terminal");
                    assert_eq!(
                        jobs.received_requests().await.unwrap().len(),
                        completed_jobs,
                        "unexpected provider reads after the {binary} {phase} journey"
                    );
                }
            }
            if let Some((stop, task)) = worker {
                stop.send(())
                    .expect("worker remains alive until the clients finish");
                task.await.expect("external-job worker completed cleanly");
            }
        }
        if let Some(jobs) = jobs {
            jobs.verify().await;
        }
        server.abort();
        let _ = server.await;
        drop(state);
        f.stop().await;
    }
}

/// Read JSONL audit entries for one action. When `allow_absent` is true, only
/// `NotFound` maps to an empty list; other I/O or JSON parse errors fail
/// without exposing raw file contents.
fn audit_entries_for_action(
    path: &std::path::Path,
    action: &str,
    allow_absent: bool,
) -> std::result::Result<Vec<Value>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if allow_absent && error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => {
            return Err(format!(
                "failed to read {action} audit file (io kind={:?})",
                error.kind()
            ));
        }
    };
    let mut entries = Vec::new();
    for line in text.lines() {
        let entry: Value = serde_json::from_str(line)
            .map_err(|_| format!("{action} audit file contained invalid JSON"))?;
        if entry["record"]["action"].as_str() == Some(action) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// The hold audit entries for runs whose retained definition does not restore.
fn definition_refused_audit(path: &std::path::Path) -> Vec<Value> {
    audit_entries_for_action(path, "definition-refused", true)
        .unwrap_or_else(|error| panic!("{error}"))
}

/// One reported held run names the run, its workflow and revision, the
/// original finding and operator advice, never the authoring suggestion.
fn assert_held_run_with_finding(entry: &Value, run: Uuid, revision: &str, finding_code: &str) {
    assert_eq!(entry["runId"], run.to_string(), "{entry}");
    assert_eq!(entry["workflow"], DELAYED, "{entry}");
    assert_eq!(entry["workflowRevision"], revision, "{entry}");
    assert_eq!(entry["reason"], "definition-refused", "{entry}");
    assert_eq!(entry["findingCode"], finding_code, "{entry}");
    let advice = entry["advice"].as_str().unwrap();
    assert!(
        advice.contains("https://docs.registrystack.org/operate/coordinator/#held-runs"),
        "{advice}"
    );
    assert!(!advice.contains("Map request"), "{advice}");
    assert!(!advice.contains("Change project.id"), "{advice}");
    assert!(
        advice.contains("nothing will run for it")
            && advice.contains("original definition and bindings"),
        "{advice}"
    );
    // The advice states the run's state; it prescribes no upgrade procedure.
    for procedure in ["upgrad", "release that", "deployment-status", "settle"] {
        assert!(!advice.contains(procedure), "{advice}");
    }
}

fn assert_held_runs_reported(entries: &[Value], expected: &[(Uuid, &str, &str)]) {
    assert_eq!(
        entries.len(),
        expected.len(),
        "expected {} reported held runs",
        expected.len()
    );
    for &(run, revision, finding_code) in expected {
        let run_id = run.to_string();
        let entry = entries
            .iter()
            .find(|entry| entry["runId"].as_str() == Some(run_id.as_str()))
            .unwrap_or_else(|| panic!("expected held run {run_id} in reported heldRuns"));
        assert_held_run_with_finding(entry, run, revision, finding_code);
    }
}

fn assert_definition_refused_audit_for(
    audit_path: &std::path::Path,
    held_runs: &[Uuid],
    finding_code: &str,
) {
    let audited = definition_refused_audit(audit_path);
    assert_eq!(
        audited.len(),
        held_runs.len() * 2,
        "expected one request/response audit pair per held run"
    );
    for pair in audited.chunks_exact(2) {
        assert_eq!(pair[0]["phase"], "request");
        assert_eq!(pair[1]["phase"], "response");
        assert_eq!(pair[0]["correlation"], pair[1]["correlation"]);
        assert_eq!(pair[0]["record"]["findingCode"], finding_code);
        assert_eq!(pair[1]["record"]["outcome"], "held");
    }
    for entry in &audited {
        let rendered = entry.to_string();
        for held in held_runs {
            assert!(
                !rendered.contains(&held.to_string()),
                "definition-refused audit entry leaked a raw run id"
            );
        }
    }
}

fn assert_definition_refused_audit(audit_path: &std::path::Path, held: Uuid, finding_code: &str) {
    assert_definition_refused_audit_for(audit_path, &[held], finding_code);
}

async fn assert_held_runs_operator_views(
    http: &reqwest::Client,
    origin: &str,
    operator: &str,
    expected: &[(Uuid, &str, &str)],
) {
    for &(held, revision, _) in expected {
        let status: Value = http
            .get(format!("{origin}/v1/runs/{held}"))
            .bearer_auth(operator)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            (
                status["state"].as_str(),
                status["failureCode"].as_str(),
                status["workflowRevision"].as_str(),
            ),
            (
                Some("attention"),
                Some("definition-refused"),
                Some(revision),
            ),
            "held run status mismatch"
        );
        let time = |name: &str| {
            chrono::DateTime::parse_from_rfc3339(status[name].as_str().unwrap()).unwrap()
        };
        assert!(time("stoppedAt") > time("admittedAt"), "{status}");
        let response = http
            .get(format!("{origin}/v1/runs/{held}/inspect"))
            .bearer_auth(operator)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let inspection: Value = response.json().await.unwrap();
        assert_eq!(inspection["recovery"]["retryAllowed"], false);
        assert_eq!(inspection["recovery"]["reason"], "snapshot-incompatible");
    }

    let page: Value = http
        .get(format!("{origin}/v1/runs?limit=10&attention=true"))
        .bearer_auth(operator)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let attention: std::collections::BTreeSet<String> = page["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| run["runId"].as_str().unwrap().to_owned())
        .collect();
    let expected_ids: std::collections::BTreeSet<String> = expected
        .iter()
        .map(|(held, _, _)| held.to_string())
        .collect();
    assert_eq!(attention, expected_ids, "attention list mismatch");

    let doctor: Value = http
        .get(format!("{origin}/v1/doctor"))
        .bearer_auth(operator)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(doctor["activationReady"], true);
    assert_eq!(doctor["state"]["heldRunCount"], expected.len());
    let reported = doctor["state"]["heldRuns"].as_array().unwrap();
    assert_held_runs_reported(reported, expected);
}

async fn assert_held_run_operator_views(
    http: &reqwest::Client,
    origin: &str,
    operator: &str,
    held: Uuid,
    revision: &str,
    finding_code: &str,
) {
    assert_held_runs_operator_views(http, origin, operator, &[(held, revision, finding_code)])
        .await;
}

async fn assert_held_run_recovery_refused(
    http: &reqwest::Client,
    origin: &str,
    operator: &str,
    held: Uuid,
) {
    for action in ["retry-same", "reconcile"] {
        let response = http
            .post(format!("{origin}/v1/runs/{held}/{action}"))
            .bearer_auth(operator)
            .json(&json!({"reasonCode":"incident","operatorReference":"HELD-1"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 409, "{action}");
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "run.definition-incompatible",
            "{action}"
        );
    }
}

async fn assert_retained_definition_refusal_holds_run_alone(
    refused_snapshot: &str,
    expected_finding: &str,
) {
    let f = TwoFlowFixture::start().await;
    let delayed_v1 = f.pin(&f.delayed_project, "held-delayed-v1");
    let (path, runtime, workflows) = f.runtime("held.yaml", json!([delayed_v1]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();

    // Two due runs. The earlier one receives a retained snapshot that this
    // version refuses to restore.
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();
    let producer = f.token("producer-a", "owner-a", "coordinator:start");
    let operator = f.token("operator", "operator", "coordinator:operate");
    let input = |minutes: i64| json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(minutes)).to_rfc3339()});
    let (status, body) = start_run(&http, &origin, &producer, "held", DELAYED, input(-2)).await;
    assert_eq!(status, 200, "{body}");
    let held = Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap();
    let revision = body["workflowRevision"].as_str().unwrap().to_owned();
    let (status, body) = start_run(&http, &origin, &producer, "healthy", DELAYED, input(-1)).await;
    assert_eq!(status, 200, "{body}");
    let healthy = Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap();
    server.abort();
    let _ = server.await;
    f.replace_snapshot(held, refused_snapshot, &[81; 32]).await;
    let before = f.run_progress(held).await;
    assert_eq!(
        (
            before.2.as_str(),
            before.3.as_str(),
            before.4,
            before.5,
            before.6
        ),
        ("due", "pending", 0, false, false)
    );
    assert_eq!(before.1, None);

    // The preflight reports the run and changes nothing.
    let checked = local_cli(&path, "deployment-status", true);
    let reported = checked["heldRuns"].as_array().expect("heldRuns");
    assert_eq!(reported.len(), 1, "{checked}");
    assert_held_run_with_finding(&reported[0], held, &revision, expected_finding);
    assert_eq!(
        f.run_progress(held).await,
        before,
        "the preflight holds nothing"
    );
    // So does the plan, which names the run this version would hold.
    let planned = local_cli(&path, "plan", true);
    assert_eq!(planned["appliesUnattended"], false, "{planned:#}");
    assert_eq!(
        planned["unattendedReasons"][0]["code"],
        "coordinator.unattended.runs-held"
    );
    assert!(planned["unattendedReasons"][0]["message"]
        .as_str()
        .unwrap()
        .contains("held or to be held while it serves: 1;"));
    assert_eq!(f.run_progress(held).await, before, "the plan holds nothing");

    // Startup serves. It holds only the refused run and audits that once,
    // before the hold, by reference.
    let audit_path = f.root_path.join("audit.jsonl");
    assert!(definition_refused_audit(&audit_path).is_empty());
    let store = deployment::open(&runtime, false).await.unwrap();
    for (_, package) in workflows.iter() {
        store
            .definitions()
            .seed(package.definition.clone())
            .unwrap();
    }
    deployment::check_serving(&store, &runtime, workflows.digest())
        .await
        .expect("startup serves with a held run");
    let held_state = f.run_progress(held).await;
    assert_eq!(
        held_state,
        (
            "running".to_owned(),
            None,
            "due".to_owned(),
            "pending".to_owned(),
            0,
            false,
            false
        )
    );
    assert_eq!(f.run_progress(healthy).await.1, None);
    assert_definition_refused_audit(&audit_path, held, expected_finding);
    deployment::check_serving(&store, &runtime, workflows.digest())
        .await
        .unwrap();
    assert_eq!(
        definition_refused_audit(&audit_path).len(),
        2,
        "a held run is audited once"
    );

    // Readiness, a new admission and the healthy run carry on; the held run,
    // although due first, is never claimed.
    let (origin, server) =
        serve_fixture(store_http_state(store.clone(), &runtime, &workflows).await).await;
    let ready = http.get(format!("{origin}/ready")).send().await.unwrap();
    assert_eq!(ready.status(), 200);
    let (status, body) =
        start_run(&http, &origin, &producer, "after-hold", DELAYED, input(20)).await;
    assert_eq!(status, 200, "{body}");
    let adapters: Arc<dyn registry_coordinator::protocol::AdapterSet> =
        Arc::new(HttpAdapters::new(&runtime).unwrap());
    let worker = registry_coordinator::worker::Worker::new(store.clone(), adapters);
    assert!(worker.tick().await.unwrap());
    assert_eq!(f.run_progress(healthy).await.2, "read-application");
    assert_eq!(f.run_progress(held).await, held_state);

    // Operators see the held run and its reason in status, the attention
    // list, inspection and doctor.
    assert_held_run_operator_views(&http, &origin, &operator, held, &revision, expected_finding)
        .await;

    // Retry and reconcile refuse the held run with its reason.
    assert_held_run_recovery_refused(&http, &origin, &operator, held).await;
    assert_eq!(f.run_progress(held).await, held_state);
    server.abort();
    let _ = server.await;

    // A corrected package applies while the run stays held.
    let workflow_path = f.delayed_project.join("workflow.yaml");
    let mut workflow: Value = yaml_value(
        &fs::read_to_string(&workflow_path).unwrap(),
        registry_coordinator::authoring::API_VERSION,
        registry_coordinator::authoring::KIND,
    )
    .unwrap();
    workflow["project"]["version"] = json!("2");
    let deadline = workflow["workflow"]["deadlineSeconds"].as_u64().unwrap();
    workflow["workflow"]["deadlineSeconds"] = json!(deadline + 1);
    fs::write(&workflow_path, serde_norway::to_string(&workflow).unwrap()).unwrap();
    let delayed_v2 = f.pin(&f.delayed_project, "held-delayed-v2");
    let (_, runtime_v2, workflows_v2) = f.runtime("held-v2.yaml", json!([delayed_v2]));
    // The first apply's store still owns the apply audit companion.
    drop(migration);
    let migration = deployment::open_ctl(&runtime_v2, true).await.unwrap();
    let applied = deployment::apply(&migration, &runtime_v2, &workflows_v2, &[], None)
        .await
        .expect("apply is not refused because a run is held");
    assert_eq!(changes(&applied), pairs(&[(DELAYED, "replace")]));
    assert_eq!(f.run_progress(held).await, held_state);

    // A cancel ends it, and the same request can start again on the new package.
    // The first service still owns its audit file.
    drop(worker);
    drop(store);
    let (origin, server) = serve_runtime(&runtime_v2, &workflows_v2).await;
    let response = http
        .post(format!("{origin}/v1/runs/{held}/cancel"))
        .bearer_auth(&operator)
        .json(&json!({"reasonCode":"request-withdrawn","operatorReference":"HELD-1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<Value>().await.unwrap()["state"],
        "cancelled"
    );
    let (status, body) = start_run(&http, &origin, &producer, "again", DELAYED, input(20)).await;
    assert_eq!(status, 200, "{body}");
    assert_ne!(body["workflowRevision"], revision.as_str(), "{body}");
    server.abort();
    let _ = server.await;
    f.stop().await;
}

/// A retained run whose definition this version no longer restores is held
/// on its own. The deployment keeps serving, admitting and progressing every
/// other run, nothing runs for the held run, and operators find it with its
/// reason before and after the upgrade.
#[tokio::test]
async fn a_run_whose_retained_definition_does_not_restore_is_held_alone() {
    assert_retained_definition_refusal_holds_run_alone(
        &refused_snapshot::not_run_owned(),
        refused_snapshot::FINDING,
    )
    .await;
}

/// A synthetic retained current-ABI snapshot whose `workflow.id` is not a
/// `LocalId` (`Upper_Flow`) fails restore with `definition.shape` and is held
/// on its own without blocking healthy runs or releasing the hold on package
/// replacement. v0.59.0 did not serve non-`LocalId` workflow IDs; this pins
/// the retained-snapshot hold path for `definition.shape`.
#[tokio::test]
async fn a_run_whose_retained_definition_has_non_local_workflow_id_is_held_alone() {
    let refused = refused_snapshot::non_local_workflow_id();
    assert_retained_definition_refusal_holds_run_alone(&refused, refused_snapshot::SHAPE_FINDING)
        .await;
}

/// So is a run on a package with a `$ref` that leads back to itself.
#[tokio::test]
async fn a_run_whose_retained_definition_has_a_circular_reference_is_held_alone() {
    let refused = refused_snapshot::circular_reference();
    assert_retained_definition_refusal_holds_run_alone(
        &refused,
        refused_snapshot::CIRCULAR_FINDING,
    )
    .await;
}

/// The start of a version that reads the definition again lifts the hold. The
/// readiness check does not, so replicas of two versions do not undo each other.
#[tokio::test]
async fn a_start_lifts_the_hold_of_a_run_that_can_be_read_again() {
    let mut f = TwoFlowFixture::start().await;
    // This profile reads the runs of the workflow and may not recover them.
    let readers = &mut f.workflow_profiles.get_mut(DELAYED).unwrap().1;
    readers.push("operator-b".to_owned());
    let delayed = f.pin(&f.delayed_project, "lifted-delayed");
    let (_, runtime, workflows) = f.runtime("lifted.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();
    let producer = f.token("producer-a", "owner-a", "coordinator:start");
    let operator = f.token("operator", "operator", "coordinator:operate");
    let mut runs = Vec::new();
    for key in ["again", "never"] {
        let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()});
        let (status, body) = start_run(&http, &origin, &producer, key, DELAYED, input).await;
        assert_eq!(status, 200, "{body}");
        runs.push(Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap());
    }
    server.abort();
    let _ = server.await;
    let [again, never] = runs[..] else {
        unreachable!()
    };
    let original = f.sealed_snapshot(again).await;
    let before = f.run_progress(again).await;
    for run in [again, never] {
        f.replace_snapshot(run, &refused_snapshot::not_run_owned(), &[81; 32])
            .await;
    }
    let store = deployment::open(&runtime, false).await.unwrap();
    deployment::check_serving(&store, &runtime, workflows.digest())
        .await
        .unwrap();
    f.set_sealed_snapshot(again, &original).await;

    let (origin, server) =
        serve_fixture(store_http_state(store.clone(), &runtime, &workflows).await).await;
    let read = |path: String| {
        let request = http.get(format!("{origin}{path}")).bearer_auth(&operator);
        async move {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), 200, "{path}");
            response.json::<Value>().await.unwrap()
        }
    };
    let held = |page: Value| {
        let mut held: Vec<_> = page["runs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|run| Uuid::parse_str(run["runId"].as_str().unwrap()).unwrap())
            .collect();
        held.sort_unstable();
        held
    };
    let list = || read("/v1/runs?limit=10&failureCode=definition-refused".into());
    let mut both = vec![again, never];
    both.sort_unstable();
    let ready = http.get(format!("{origin}/ready")).send().await.unwrap();
    assert_eq!(ready.status(), 200);
    assert_eq!(
        held(list().await),
        both,
        "the readiness check lifts nothing"
    );
    let inspection = read(format!("/v1/runs/{again}/inspect")).await;
    assert_eq!(inspection["recovery"]["reason"], "snapshot-incompatible");

    deployment::check_serving(&store, &runtime, workflows.digest())
        .await
        .unwrap();
    assert_eq!(held(list().await), [never]);
    assert_eq!(f.run_progress(again).await, before);
    let status = read(format!("/v1/runs/{again}")).await;
    assert_eq!(status["state"], "running", "{status}");
    assert!(status.get("failureCode").is_none_or(Value::is_null));
    let story = read(format!("/v1/runs/{again}/history?limit=100")).await;
    let holds: Vec<_> = story["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["cause"] == "definition-refused")
        .map(|entry| entry["kind"].as_str().unwrap())
        .collect();
    assert_eq!(holds, ["held", "hold-lifted"], "{story}");
    let audited = audit_entries_for_action(
        &f.root_path.join("audit.jsonl"),
        "definition-hold-lifted",
        true,
    )
    .unwrap();
    assert_eq!(audited.len(), 2, "one request and its response");
    assert_eq!(audited[1]["record"]["outcome"], "lifted");

    // Whoever may only read the held run cannot end it.
    let reader = f.token("operator-b", "operator-b", "coordinator:operate");
    let seen = http
        .get(format!("{origin}/v1/runs/{never}"))
        .bearer_auth(&reader)
        .send()
        .await
        .unwrap();
    assert_eq!(seen.status(), 200);
    let progress = f.run_progress(never).await;
    for action in ["cancel", "settle-reminder"] {
        let refused = http
            .post(format!("{origin}/v1/runs/{never}/{action}"))
            .bearer_auth(&reader)
            .json(&json!({"reasonCode":"incident","operatorReference":"HELD-1"}))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), 403, "{action}");
        let problem: Value = refused.json().await.unwrap();
        assert_eq!(problem["code"], "operation.not-authorized", "{action}");
    }
    assert_eq!(f.run_progress(never).await, progress);
    assert_eq!(held(list().await), [never]);

    // The other run stays held, and a cancel ends it. Its step was never sent,
    // so no receipt is left to check.
    let act = |action: &str, expected: Option<Value>| {
        let mut body = json!({"reasonCode":"incident","operatorReference":"HELD-2"});
        if let Some(expected) = expected {
            body["expected"] = expected;
        }
        let request = http
            .post(format!("{origin}/v1/runs/{never}/{action}"))
            .bearer_auth(&operator)
            .json(&body);
        async move {
            let response = request.send().await.unwrap();
            (response.status(), response.json::<Value>().await.unwrap())
        }
    };
    // Whoever inspected the run before the hold counted on its cancel route.
    let step = f.run_progress(never).await.2;
    let kept = f.run_progress(never).await;
    for (step, generation, held) in [
        (step.as_str(), 1, false),
        (step.as_str(), 2, true),
        ("another-step", 1, true),
    ] {
        let expected = json!({"step":step,"generation":generation,"held":held});
        let (code, body) = act("cancel", Some(expected)).await;
        assert_eq!(code, 409, "{body}");
        assert_eq!(body["code"], "run.cancel-refused");
        assert_eq!(f.run_progress(never).await, kept);
    }
    let expected = json!({"step":step,"generation":1,"held":true});
    let (code, body) = act("cancel", Some(expected.clone())).await;
    assert_eq!(
        (code, &body["state"]),
        (reqwest::StatusCode::OK, &json!("cancelled")),
        "{body}"
    );
    // The same request again, after a lost answer, shows how the run ended.
    let (code, body) = act("cancel", Some(expected)).await;
    assert_eq!(
        (code, &body["state"]),
        (reqwest::StatusCode::OK, &json!("cancelled")),
        "{body}"
    );
    let (code, body) = act("reconcile", None).await;
    assert_eq!(code, 409, "{body}");
    assert_eq!(body["code"], "run.definition-incompatible");
    assert!(held(list().await).is_empty());
    server.abort();
    let _ = server.await;
    f.stop().await;
}

/// A failure that nobody can recover has ended, also while its office still has
/// work. A start that cannot read its definition holds only the open runs.
#[tokio::test]
async fn a_start_does_not_hold_a_failed_run_that_was_handed_over() {
    let f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "failed-delayed");
    let (_, runtime, workflows) = f.runtime("failed.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();
    let producer = f.token("producer-a", "owner-a", "coordinator:start");
    let mut runs = Vec::new();
    for key in ["failed", "open"] {
        let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()});
        let (status, body) = start_run(&http, &origin, &producer, key, DELAYED, input).await;
        assert_eq!(status, 200, "{body}");
        runs.push(Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap());
    }
    server.abort();
    let _ = server.await;
    let [failed, open] = runs[..] else {
        unreachable!()
    };
    f.admin
        .batch_execute(&format!(
            "UPDATE {0}.jobs SET state='delivered',attempt=1,next_attempt_at=NULL,delivered_at=clock_timestamp() WHERE run_id='{failed}';
             UPDATE {0}.runs SET state='failed',failure_code='mapping-invalid',completed_at=clock_timestamp(),state_since=clock_timestamp() WHERE run_id='{failed}';
             INSERT INTO {0}.run_work(run_id,workflow_id,step,visit,state,office_key,body)
               SELECT run_id,workflow_id,step,0,'open','office','{{}}' FROM {0}.runs WHERE run_id='{failed}'",
            f.namespace
        ))
        .await
        .unwrap();
    for run in runs {
        f.replace_snapshot(run, &refused_snapshot::not_run_owned(), &[81; 32])
            .await;
    }
    let store = deployment::open(&runtime, false).await.unwrap();
    deployment::check_serving(&store, &runtime, workflows.digest())
        .await
        .unwrap();
    let held: Vec<Uuid> = f
        .admin
        .query(
            &format!(
                "SELECT run_id FROM {}.runs WHERE hold_code IS NOT NULL",
                f.namespace
            ),
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(held, [open]);
    f.stop().await;
}

/// `check-actions` counts the open runs that could still reach an Action, from
/// the contract saved in each run, and changes nothing.
#[tokio::test]
async fn check_actions_counts_the_runs_that_a_register_change_could_stop() {
    let mut f = TwoFlowFixture::start().await;
    // Nothing listens there, so the running register is never reached.
    f.doc["connections"]["applications"]["baseUrl"] = json!("https://127.0.0.1:9");
    f.doc["connections"]["applications"]["authorization"]["tokenEndpoint"] =
        json!("https://127.0.0.1:9/token");
    let governed = f.pin(&TwoFlowFixture::governed_project(), "actions-governed");
    let (path, runtime, workflows) = f.runtime("actions.yaml", json!([governed]));
    let current = TwoFlowFixture::governed_project().join("generated/applications.contract.json");
    let with_file = |file: &std::path::Path| format!("applications={}", file.display());
    let check = |file: &std::path::Path, success: bool| {
        local_cli_args(
            &path,
            &["check-actions", "--action-contracts", &with_file(file)],
            success,
        )
    };

    // Before the first activation the packages are compared, with no open run.
    let empty = check(&current, true);
    assert_eq!(empty["actions"][0]["comparison"], "equal", "{empty}");
    assert_eq!(empty["actions"][0]["openRuns"], 0);
    assert!(empty["workflows"][0].get("activePackageDigest").is_none());

    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    drop(migration);

    // A prepared version 2 fits the next register. Without any run, version 1
    // is still the one on which the next case starts.
    let changed = f.root_path.join("changed.json");
    let mut export: Value = serde_json::from_slice(&fs::read(&current).unwrap()).unwrap();
    for action in export["actions"].as_array_mut().unwrap() {
        action["revision"] = json!(format!("sha256:{}", "f".repeat(64)));
    }
    fs::write(&changed, export.to_string()).unwrap();
    let project = f.root_path.join("version-2");
    fs::create_dir_all(project.join("generated")).unwrap();
    for file in ["workflow.yaml", "functions.rhai", "procedure.bpmn"] {
        fs::copy(
            TwoFlowFixture::governed_project().join(file),
            project.join(file),
        )
        .unwrap();
    }
    fs::copy(
        &changed,
        project.join("generated/applications.contract.json"),
    )
    .unwrap();
    let second = f.pin(&project, "actions-version-2");
    let (prepared, _, _) = f.runtime("actions-2.yaml", json!([second]));
    let active_root = governed["root"].as_str().unwrap();
    let next = |more: &[&str]| {
        let option = with_file(&changed);
        let arguments = [&["check-actions", "--action-contracts", &option][..], more].concat();
        local_cli_args(&prepared, &arguments, false)
    };
    let alone = next(&[]);
    assert_eq!(
        alone["diagnostics"][0]["code"],
        "coordinator.command.action-active-packages-not-compared"
    );
    assert_eq!(alone["actions"].as_array().unwrap().len(), 1, "{alone}");
    let line = &alone["actions"][0];
    assert_eq!(line["comparison"], "equal", "version 2 itself fits");
    assert_eq!(
        (&line["inActivePackage"], &line["inRuntimeFilePackage"]),
        (&json!(false), &json!(true))
    );
    let line = &alone["workflows"][0];
    assert_eq!(line["activePackageDigest"], governed["expectedDigest"]);
    assert_eq!(line["runtimeFilePackageDigest"], second["expectedDigest"]);
    assert_eq!(line["activePackageCompared"], false);
    let both = next(&["--active-package", active_root]);
    assert_eq!(
        both["diagnostics"][0]["code"],
        "coordinator.command.action-contracts-differ"
    );
    let lines = both["actions"].as_array().unwrap();
    assert_eq!(lines.len(), 2, "{both}");
    for line in lines {
        let expected = if line["inActivePackage"] == true {
            "different"
        } else {
            "equal"
        };
        assert_eq!(line["comparison"], expected);
    }
    let wrong = next(&["--active-package", second["root"].as_str().unwrap()]);
    assert_eq!(
        wrong["diagnostics"][0]["code"],
        "coordinator.command.action-active-package"
    );

    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();
    let producer = f.token("producer-b", "owner-b", "coordinator:start");
    let mut runs = Vec::new();
    for key in [
        "before",
        "standing",
        "past",
        "unreadable",
        "earlier-version",
    ] {
        let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001"});
        let (status, body) = start_run(&http, &origin, &producer, key, GOVERNED, input).await;
        assert_eq!(status, 200, "{body}");
        runs.push(Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap());
    }
    server.abort();
    let _ = server.await;
    for (run, step) in [(runs[1], "request-information"), (runs[2], "notify")] {
        f.admin
            .execute(
                &format!("UPDATE {}.runs SET step=$2 WHERE run_id=$1", f.namespace),
                &[&run, &step],
            )
            .await
            .unwrap();
    }
    // Two runs already stopped at the Action because the register differed. One
    // of them waits, and an earlier version ended the other as failed. The
    // third stopped there for a reason that has nothing to do with the register.
    for (run, state, code, minutes) in [
        (runs[1], "attention", "action-contract-changed", 0),
        (runs[4], "failed", "prepared-command-mismatch", 60),
        (runs[0], "attention", "product-forbidden", 120),
    ] {
        f.admin
            .execute(
                &format!(
                    "UPDATE {}.runs SET step='request-information',state=$2,failure_code=$3,
                         state_since=transaction_timestamp()-make_interval(mins=>$4) WHERE run_id=$1",
                    f.namespace
                ),
                &[&run, &state, &code, &minutes],
            )
            .await
            .unwrap();
    }
    let stored = || async {
        f.admin
            .query_one(
                &format!(
                    "SELECT jsonb_agg(to_jsonb(r) ORDER BY run_id) FROM {}.runs r",
                    f.namespace
                ),
                &[],
            )
            .await
            .unwrap()
            .get::<_, Value>(0)
    };
    let before = stored().await;

    let equal = check(&current, true);
    let line = &equal["actions"][0];
    assert_eq!(line["step"], "request-information", "{equal}");
    assert_eq!(
        (&line["openRuns"], &line["openRunsAtStep"]),
        (&json!(4), &json!(3))
    );
    assert_eq!(line["stoppedRuns"], 2, "only the register's own reasons");
    let oldest: chrono::DateTime<Utc> = line["oldestStoppedAt"].as_str().unwrap().parse().unwrap();
    let ago = (Utc::now() - oldest).num_minutes();
    assert!((60..90).contains(&ago), "the failed run, {ago} minutes ago");
    assert_eq!(line["comparedWith"], "file");
    assert_eq!(line["inActivePackage"], true);
    assert!(line["oldestAdmittedAt"].is_string());

    let different = check(&changed, false);
    assert_eq!(
        different["diagnostics"][0]["code"],
        "coordinator.command.action-contracts-differ"
    );
    assert_eq!(different["actions"][0]["comparison"], "different");
    assert_eq!(
        different["actions"][0]["openRuns"], 4,
        "the counts are still there"
    );

    let away = local_cli(&path, "check-actions", false);
    assert_eq!(
        away["diagnostics"][0]["code"],
        "coordinator.command.action-contracts-not-compared"
    );
    assert_eq!(away["actions"][0]["comparison"], "not-reachable", "{away}");
    assert_eq!(away["actions"][0]["openRuns"], 4);

    // A run past the Action does not count. One that cannot be read is named.
    f.replace_snapshot(runs[3], &refused_snapshot::not_run_owned(), &[81; 32])
        .await;
    let unread = check(&current, false);
    assert_eq!(
        unread["diagnostics"][0]["code"],
        "coordinator.command.action-runs-not-counted"
    );
    assert_eq!(unread["unreadableRuns"], 1);
    assert_eq!(unread["actions"][0]["openRuns"], 3);

    let unknown = local_cli_args(
        &path,
        &["check-actions", "--action-contracts", "notices=x.json"],
        false,
    );
    assert_eq!(
        unknown["diagnostics"][0]["code"],
        "coordinator.command.action-contracts-file"
    );
    f.replace_snapshot(
        runs[3],
        &workflows
            .get(GOVERNED)
            .unwrap()
            .definition
            .snapshot()
            .unwrap(),
        &[81; 32],
    )
    .await;
    let mut after = stored().await;
    let mut before = before;
    // The test itself sealed that snapshot again.
    for rows in [&mut before, &mut after] {
        for row in rows.as_array_mut().unwrap() {
            row.as_object_mut().unwrap().remove("snapshot");
        }
    }
    assert_eq!(after, before, "the check changes nothing");
    f.stop().await;
}

/// Only a definite definition refusal holds a run. A retained snapshot that
/// does not open, or a store that is unavailable, fails the check as before
/// and holds nothing, and a run whose snapshot opens again is not held.
#[tokio::test]
async fn an_unreadable_snapshot_or_store_outage_fails_the_check_and_holds_nothing() {
    let f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "outage-delayed");
    let (path, runtime, workflows) = f.runtime("outage.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();
    let producer = f.token("producer-a", "owner-a", "coordinator:start");
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001","sendAfter":(Utc::now()+chrono::Duration::minutes(20)).to_rfc3339()});
    let (status, body) = start_run(&http, &origin, &producer, "outage", DELAYED, input).await;
    assert_eq!(status, 200, "{body}");
    let run = Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap();
    server.abort();
    let _ = server.await;
    let original = f.sealed_snapshot(run).await;
    let before = f.run_progress(run).await;
    let store = deployment::open(&runtime, false).await.unwrap();

    // A snapshot sealed under another key does not open. That is a custody
    // failure, whatever the snapshot holds.
    // The status report runs first: this test blocks on that process, so no
    // refused in-process transaction may still be waiting for its rollback.
    f.replace_snapshot(run, &refused_snapshot::not_run_owned(), &[99; 32])
        .await;
    let report = local_cli(&path, "deployment-status", false);
    assert_ne!(
        report["diagnostics"][0]["code"], "coordinator.command.definition-refused",
        "{report}"
    );
    let refusal = deployment::check_serving(&store, &runtime, workflows.digest())
        .await
        .unwrap_err();
    assert_ne!(refusal.code, "definition-refused", "{refusal:?}");
    assert_ne!(refusal.code, refused_snapshot::FINDING, "{refusal:?}");
    assert_eq!(f.run_progress(run).await, before);

    // Once the snapshot opens again, the run restores and is not held.
    f.set_sealed_snapshot(run, &original).await;
    deployment::check_serving(&store, &runtime, workflows.digest())
        .await
        .unwrap();
    assert_eq!(f.run_progress(run).await, before);

    // A store outage fails the check as unavailable, even with a refused
    // snapshot retained, and holds nothing.
    f.replace_snapshot(run, &refused_snapshot::not_run_owned(), &[81; 32])
        .await;
    f.disconnect_runtime_role().await;
    let refusal = deployment::check_serving(&store, &runtime, workflows.digest())
        .await
        .unwrap_err();
    assert_eq!(refusal.code, "store-unavailable", "{refusal:?}");
    f.reconnect_runtime_role().await;
    assert_eq!(f.run_progress(run).await, before);
    assert!(definition_refused_audit(&f.root_path.join("audit.jsonl")).is_empty());
    f.stop().await;
}

/// Access profile roles (`actsAs: requester` vs `actsAs: operator`) and
/// workflow/deployment profile lists enforce every route boundary end to end.
#[tokio::test]
async fn access_profile_roles_and_workflow_grants_enforce_every_route_boundary() {
    let mut f = TwoFlowFixture::start().await;
    // Deployment grants:
    // - `deployment-operator`: deployment operator + deployment recovery, NO workflow grants
    // - `operator`: deployment operator ONLY (not deployment recovery); read-only on DELAYED (not recovery)
    // - `operator-a`: workflow operator + workflow recovery on DELAYED ONLY (not GOVERNED, not deployment)
    // - `operator-b`: the operator that GOVERNED needs for its deadline office
    f.doc["deployment"]["operatorProfiles"] = json!(["operator", "deployment-operator"]);
    f.doc["deployment"]["recoveryProfiles"] = json!(["deployment-operator"]);
    f.workflow_profiles.insert(
        DELAYED.to_owned(),
        (
            vec!["producer-a".to_owned()],
            vec!["operator-a".to_owned(), "operator".to_owned()],
            vec!["operator-a".to_owned()],
        ),
    );
    f.workflow_profiles.insert(
        GOVERNED.to_owned(),
        (
            vec!["producer-b".to_owned()],
            vec!["operator-b".to_owned()],
            vec!["operator-b".to_owned()],
        ),
    );

    let delayed = f.pin(&f.delayed_project, "access-matrix-delayed");
    let governed = f.pin(
        &TwoFlowFixture::governed_project(),
        "access-matrix-governed",
    );
    let (_, runtime, workflows) = f.runtime("access-matrix.yaml", json!([delayed, governed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();

    let producer_a = f.token("producer-a", "owner-a", "coordinator:start");
    let producer_b = f.token("producer-b", "owner-b", "coordinator:start");
    let read_only_op = f.token("operator", "operator", "coordinator:operate");
    let workflow_op = f.token("operator-a", "operator-a", "coordinator:operate");
    let deployment_op = f.token(
        "deployment-operator",
        "deployment-operator",
        "coordinator:operate",
    );

    let delayed_input = json!({
        "applicationId": "00000000-0000-4000-8000-000000000001",
        "sendAfter": (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339(),
    });
    let governed_input = json!({"applicationId": "00000000-0000-4000-8000-000000000002"});
    let (status, body) = start_run(
        &http,
        &origin,
        &producer_a,
        "matrix-delayed-1",
        DELAYED,
        delayed_input,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let delayed_run = body["runId"].as_str().unwrap().to_owned();
    let delayed_run_id: Uuid = delayed_run.parse().unwrap();

    let (status, body) = start_run(
        &http,
        &origin,
        &producer_b,
        "matrix-governed-1",
        GOVERNED,
        governed_input,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let governed_run = body["runId"].as_str().unwrap().to_owned();

    let step: String = f
        .admin
        .query_one(
            &format!("SELECT step FROM {}.jobs WHERE run_id=$1", f.namespace),
            &[&delayed_run_id],
        )
        .await
        .unwrap()
        .get(0);

    let deployment_recovery_routes = [
        (
            "/v1/restore-hold",
            json!({"reasonCode": "database-restore", "operatorReference": "OPS-1"}),
        ),
        (
            "/v1/release-restore-hold",
            json!({"reasonCode": "database-restore", "operatorReference": "OPS-1"}),
        ),
        (
            "/v1/complete-execution-recovery",
            json!({"reasonCode": "database-restore", "operatorReference": "OPS-1", "executionHistoryComplete": true, "priorDeploymentFenced": true}),
        ),
        (
            "/v1/release-admission-hold",
            json!({"reasonCode": "database-restore", "operatorReference": "OPS-1", "admissionHistoryComplete": true, "priorDeploymentFenced": true}),
        ),
        (
            "/v1/retention",
            json!({"before": Utc::now().to_rfc3339(), "limit": 10}),
        ),
        (
            "/v1/retention",
            json!({"before": Utc::now().to_rfc3339(), "limit": 10, "dryRun": true}),
        ),
    ];

    // 1. Requester is blocked (403 operation.not-authorized) from operator,
    // recovery, doctor, and deployment actions.
    for (method, path, body) in [
        ("GET", format!("/v1/runs/{delayed_run}/inspect"), None),
        ("GET", format!("/v1/runs/{delayed_run}/history"), None),
        (
            "POST",
            format!("/v1/runs/{delayed_run}/check"),
            Some(json!({"step": step})),
        ),
        (
            "POST",
            format!("/v1/runs/{delayed_run}/retry-same"),
            Some(json!({"reasonCode": "receiver-recovered"})),
        ),
        (
            "POST",
            format!("/v1/runs/{delayed_run}/cancel"),
            Some(json!({"reasonCode": "request-withdrawn"})),
        ),
        (
            "POST",
            format!("/v1/runs/{delayed_run}/reconcile"),
            Some(json!({"reasonCode": "response-lost"})),
        ),
        ("GET", "/v1/doctor".to_owned(), None),
        ("GET", "/v1/run-counts".to_owned(), None),
    ] {
        let mut req = http
            .request(method.parse().unwrap(), format!("{origin}{path}"))
            .bearer_auth(&producer_a);
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), 403, "requester {method} {path}");
        assert_eq!(
            resp.json::<Value>().await.unwrap()["code"],
            "operation.not-authorized",
            "requester {method} {path}"
        );
    }
    for (path, payload) in &deployment_recovery_routes {
        let resp = http
            .post(format!("{origin}{path}"))
            .bearer_auth(&producer_a)
            .json(payload)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "requester POST {path}");
        assert_eq!(
            resp.json::<Value>().await.unwrap()["code"],
            "operation.not-authorized",
            "requester POST {path}"
        );
    }

    // 2. Operator outside a workflow's `operatorProfiles` gets 404 run.not-visible
    // on status, inspect, check-now, retry-same, cancel, reconcile, and empty `list`.
    for (credential, hidden_run, label) in [
        (
            &deployment_op,
            delayed_run.as_str(),
            "deployment-operator on delayed",
        ),
        (
            &workflow_op,
            governed_run.as_str(),
            "operator-a on governed",
        ),
    ] {
        for (method, path, body) in [
            ("GET", format!("/v1/runs/{hidden_run}"), None),
            ("GET", format!("/v1/runs/{hidden_run}/inspect"), None),
            ("GET", format!("/v1/runs/{hidden_run}/history"), None),
            (
                "POST",
                format!("/v1/runs/{hidden_run}/check"),
                Some(json!({"step": step})),
            ),
            (
                "POST",
                format!("/v1/runs/{hidden_run}/retry-same"),
                Some(json!({"reasonCode": "receiver-recovered"})),
            ),
            (
                "POST",
                format!("/v1/runs/{hidden_run}/cancel"),
                Some(json!({"reasonCode": "request-withdrawn"})),
            ),
            (
                "POST",
                format!("/v1/runs/{hidden_run}/reconcile"),
                Some(json!({"reasonCode": "response-lost"})),
            ),
        ] {
            let mut req = http
                .request(method.parse().unwrap(), format!("{origin}{path}"))
                .bearer_auth(credential);
            if let Some(payload) = body {
                req = req.json(&payload);
            }
            let resp = req.send().await.unwrap();
            assert_eq!(resp.status(), 404, "{label} {method} {path}");
            assert_eq!(
                resp.json::<Value>().await.unwrap()["code"],
                "run.not-visible",
                "{label} {method} {path}"
            );
        }
    }
    let empty_list: Value = http
        .get(format!("{origin}/v1/runs?limit=20"))
        .bearer_auth(&deployment_op)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        empty_list["runs"].as_array().unwrap().is_empty(),
        "operator outside all workflow operatorProfiles lists no runs: {empty_list}"
    );
    assert_eq!(list_flows(&http, &origin, &workflow_op).await, [DELAYED]);

    // 3. Read-only operator (in workflow `operatorProfiles`, not `recoveryProfiles`)
    // gets 200 on status, inspect, check-now, and 403 on retry-same, cancel, reconcile.
    for path in [
        format!("/v1/runs/{delayed_run}"),
        format!("/v1/runs/{delayed_run}/inspect"),
    ] {
        let resp = http
            .get(format!("{origin}{path}"))
            .bearer_auth(&read_only_op)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "read-only operator GET {path}");
    }
    // Seed a waiting row on `delayed_run` after `/inspect` so `/check` can
    // succeed with 200 for an authorized read-only operator.
    f.admin
        .execute(
            &format!(
                "INSERT INTO {}.completion_waits(run_id,step,wait_key,timeout_at) VALUES ($1,$2,'matrix-wait-key',clock_timestamp()+interval '1 hour')",
                f.namespace
            ),
            &[&delayed_run_id, &step],
        )
        .await
        .unwrap();
    let resp = http
        .post(format!("{origin}/v1/runs/{delayed_run}/check"))
        .bearer_auth(&read_only_op)
        .json(&json!({"step": step}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "read-only operator POST /v1/runs/{delayed_run}/check"
    );
    for (suffix, payload) in [
        ("/retry-same", json!({"reasonCode": "receiver-recovered"})),
        ("/cancel", json!({"reasonCode": "request-withdrawn"})),
        ("/reconcile", json!({"reasonCode": "response-lost"})),
    ] {
        let resp = http
            .post(format!("{origin}/v1/runs/{delayed_run}{suffix}"))
            .bearer_auth(&read_only_op)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "read-only operator POST {suffix}");
        assert_eq!(
            resp.json::<Value>().await.unwrap()["code"],
            "operation.not-authorized",
            "read-only operator POST {suffix}"
        );
    }

    // 4. Operator outside `deployment.operatorProfiles` gets 403 on doctor.
    let resp = http
        .get(format!("{origin}/v1/doctor"))
        .bearer_auth(&workflow_op)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["code"],
        "operation.not-authorized"
    );
    let resp = http
        .get(format!("{origin}/v1/doctor"))
        .bearer_auth(&read_only_op)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // 5. Operator outside `deployment.recoveryProfiles` gets 403 on all five
    // deployment recovery routes, even when listed in workflow `recoveryProfiles`
    // (`operator-a`) or `deployment.operatorProfiles` (`operator`).
    for (credential, label) in [
        (&workflow_op, "workflow-recovery-only operator"),
        (&read_only_op, "deployment-operator-only operator"),
    ] {
        for (path, payload) in &deployment_recovery_routes {
            let resp = http
                .post(format!("{origin}{path}"))
                .bearer_auth(credential)
                .json(payload)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 403, "{label} POST {path}");
            assert_eq!(
                resp.json::<Value>().await.unwrap()["code"],
                "operation.not-authorized",
                "{label} POST {path}"
            );
        }
    }

    server.abort();
    drop(migration);
    f.stop().await;
}

#[tokio::test]
async fn retry_confirmation_is_workflow_authorized_and_fenced_to_the_inspected_job() {
    let mut f = TwoFlowFixture::start().await;
    f.workflow_profiles.get_mut(DELAYED).unwrap().2 = vec!["operator-a".into()];
    let delayed = f.pin(&f.delayed_project, "retry-delayed");
    let (_, runtime, workflows) = f.runtime("retry.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = reqwest::Client::new();
    let producer = f.token("producer-a", "owner-a", "coordinator:start");
    let reader = f.token("operator", "operator", "coordinator:operate");
    let operator = f.token("operator-a", "operator-a", "coordinator:operate");
    let input = json!({
        "applicationId": "00000000-0000-4000-8000-000000000001",
        "sendAfter": (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339(),
    });
    let (status, body) = start_run(&http, &origin, &producer, "retry-1", DELAYED, input).await;
    assert_eq!(status, 200, "{body}");
    let run: Uuid = body["runId"].as_str().unwrap().parse().unwrap();
    let inspect = async |caller: &str| {
        http.get(format!("{origin}/v1/runs/{run}/inspect"))
            .bearer_auth(caller)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };
    let retry = |caller: &str, body: &Value| {
        http.post(format!("{origin}/v1/runs/{run}/retry-same"))
            .bearer_auth(caller)
            .json(body)
            .send()
    };
    let pending = inspect(&operator).await;
    assert_eq!(pending["recovery"]["retryAuthorized"], true);
    assert_eq!(pending["recovery"]["retryAllowed"], false);
    fixture_job_state(&f.admin, &f.namespace, run, "dead-lettered", false).await;
    let held = inspect(&reader).await;
    assert_eq!(held["recovery"]["retryAuthorized"], false);
    assert_eq!(held["recovery"]["retryAllowed"], true);
    let held = inspect(&operator).await;
    assert_eq!(held["recovery"]["retryAuthorized"], true);
    assert_eq!(held["recovery"]["retryAllowed"], true);
    let step = &held["run"]["step"];
    fn current_job(inspection: &Value) -> &Value {
        inspection["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|job| job["step"] == inspection["run"]["step"])
            .expect("the inspected run has a current job")
    }
    let generation = current_job(&held)["generation"].as_i64().unwrap();
    let confirmed = json!({"reasonCode":"receiver-recovered","operatorReference":"OPS-31",
        "expected":{"step":step,"generation":generation}});
    let denied = retry(&reader, &confirmed).await.unwrap();
    assert_eq!(denied.status(), 403);
    let positional = json!(["receiver-recovered", "OPS-31", confirmed["expected"]]);
    let response = retry(&operator, &positional).await.unwrap();
    assert_eq!(response.status(), 400);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        "request.invalid"
    );
    for expected in [
        Value::Null,
        json!([step, generation]),
        json!({"step":step}),
        json!({"generation":generation}),
        json!({"step":step,"generation":0}),
        json!({"step":step,"generation":generation,"extra":true}),
    ] {
        let malformed = json!({"reasonCode":"receiver-recovered","expected":expected});
        let response = retry(&operator, &malformed).await.unwrap();
        assert_eq!(response.status(), 400);
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "request.invalid"
        );
    }
    let mut wrong = confirmed.clone();
    wrong["expected"]["step"] = json!("another-step");
    let stale = retry(&operator, &wrong).await.unwrap();
    assert_eq!(stale.status(), 409);
    assert_eq!(
        stale.json::<Value>().await.unwrap()["code"],
        "retry.refused"
    );

    // Two confirmations of one held job can schedule just one generation.
    let (left, right) = tokio::join!(retry(&operator, &confirmed), retry(&operator, &confirmed));
    let mut responses = [left.unwrap(), right.unwrap()];
    responses.sort_by_key(|r| r.status());
    let [accepted, refused] = responses;
    assert_eq!(accepted.status(), 200);
    assert_eq!(
        accepted.json::<Value>().await.unwrap()["status"],
        "retry-scheduled"
    );
    assert_eq!(refused.status(), 409);
    assert_eq!(
        refused.json::<Value>().await.unwrap()["code"],
        "retry.refused"
    );
    let current = inspect(&operator).await;
    assert_eq!(current_job(&current)["generation"], generation + 1);
    assert_eq!(current_job(&current)["state"], "pending");

    // Even when the same step is held again, its previous confirmation is stale.
    fixture_job_state(&f.admin, &f.namespace, run, "dead-lettered", false).await;
    let stale = retry(&operator, &confirmed).await.unwrap();
    assert_eq!(stale.status(), 409);
    assert_eq!(
        stale.json::<Value>().await.unwrap()["code"],
        "retry.refused"
    );
    let current = inspect(&operator).await;
    assert_eq!(current_job(&current)["generation"], generation + 1);
    assert_eq!(current_job(&current)["state"], "dead-lettered");
    let legacy = retry(&operator, &json!({"reasonCode":"receiver-recovered"}))
        .await
        .unwrap();
    assert_eq!(legacy.status(), 200);
    let audit = fs::read_to_string(f.root_path.join("audit.jsonl")).unwrap();
    assert!(!audit.contains("another-step"));
    let records = audit
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|entry| entry["record"]["action"] == "retry-same")
        .collect::<Vec<_>>();
    let requests = records
        .iter()
        .filter(|entry| {
            entry["phase"] == "request"
                && entry["record"]["operatorReference"] == "OPS-31"
                && entry["record"]["reasonCode"] == "receiver-recovered"
        })
        .collect::<Vec<_>>();
    assert_eq!(
        requests.len(),
        4,
        "both stale and accepted requests are audited"
    );
    let mut outcomes = Vec::new();
    for request in requests {
        let mut answers = records.iter().filter(|entry| {
            entry["phase"] == "response" && entry["correlation"] == request["correlation"]
        });
        let answer = answers.next().expect("each request has an audit response");
        assert!(answers.next().is_none());
        outcomes.push(answer["record"]["outcome"].as_str().unwrap());
    }
    outcomes.sort_unstable();
    assert_eq!(outcomes, ["accepted", "unknown", "unknown", "unknown"]);
    server.abort();
    drop(migration);
    f.stop().await;
}

/// Every new step starts at generation 1, so a confirmation of an earlier step
/// can carry the same generation as the current job. The step fences it when
/// the run advanced before the request, and the replay lock fences it when the
/// run advances after the request's own check.
#[tokio::test]
async fn retry_confirmation_never_reschedules_a_step_the_run_advanced_to() {
    // Hold `step` as the run's current job, as a settled `previous` would.
    async fn advance(
        client: &impl tokio_postgres::GenericClient,
        namespace: &str,
        run: Uuid,
        previous: &str,
        step: &str,
    ) {
        let added = client
            .execute(
                &format!(
                    "INSERT INTO {namespace}.jobs
                     SELECT (jsonb_populate_record(job, jsonb_build_object('step', $3::text, 'generation', 1))).*
                     FROM {namespace}.jobs job WHERE run_id=$1 AND step=$2"
                ),
                &[&run, &previous, &step],
            )
            .await
            .unwrap();
        assert_eq!(added, 1);
        let moved = client
            .execute(
                &format!("UPDATE {namespace}.runs SET step=$2 WHERE run_id=$1"),
                &[&run, &step],
            )
            .await
            .unwrap();
        assert_eq!(moved, 1);
    }

    let mut f = TwoFlowFixture::start().await;
    f.workflow_profiles.get_mut(DELAYED).unwrap().2 = vec!["operator-a".into()];
    let delayed = f.pin(&f.delayed_project, "retry-advanced");
    let (_, runtime, workflows) = f.runtime("retry-advanced.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = reqwest::Client::new();
    let producer = f.token("producer-a", "owner-a", "coordinator:start");
    let operator = f.token("operator-a", "operator-a", "coordinator:operate");
    let input = json!({
        "applicationId": "00000000-0000-4000-8000-000000000001",
        "sendAfter": (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339(),
    });
    let (status, body) = start_run(&http, &origin, &producer, "advance-1", DELAYED, input).await;
    assert_eq!(status, 200, "{body}");
    let run: Uuid = body["runId"].as_str().unwrap().parse().unwrap();
    let retry = |step: &str| {
        http.post(format!("{origin}/v1/runs/{run}/retry-same"))
            .bearer_auth(&operator)
            .json(&json!({"reasonCode":"receiver-recovered",
                "expected":{"step":step,"generation":1}}))
            .send()
    };
    let refused = async |response: reqwest::Response| {
        assert_eq!(response.status(), 409);
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "retry.refused"
        );
    };
    let jobs = async |f: &TwoFlowFixture| -> Vec<(String, i64, String)> {
        f.admin
            .query(
                &format!(
                    "SELECT step,generation,state FROM {}.jobs WHERE run_id=$1 ORDER BY step",
                    f.namespace
                ),
                &[&run],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect()
    };
    let job = |step: &str, state: &str| (step.to_owned(), 1_i64, state.to_owned());

    // The earlier job stays replayable on its own, so only the current step
    // tells the two confirmations apart.
    fixture_job_state(&f.admin, &f.namespace, run, "dead-lettered", false).await;
    advance(&f.admin, &f.namespace, run, "due", "read-application").await;
    refused(retry("due").await.unwrap()).await;
    assert_eq!(
        jobs(&f).await,
        [
            job("due", "dead-lettered"),
            job("read-application", "dead-lettered")
        ]
    );

    // Hold the job so the request passes its own check and waits for the
    // replay lock. Then settle it and advance the run before releasing it.
    let namespace = f.namespace.clone();
    let lock = f.admin.transaction().await.unwrap();
    lock.execute(
        &format!(
            "SELECT 1 FROM {namespace}.jobs WHERE run_id=$1 AND step='read-application' FOR UPDATE"
        ),
        &[&run],
    )
    .await
    .unwrap();
    let holder: i32 = lock
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let waiting = tokio::spawn(retry("read-application"));
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while !lock
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted AND $1=ANY(pg_blocking_pids(pid)))",
                &[&holder],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
        {
            assert!(!waiting.is_finished(), "the retry never reached the lock");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the retry waits for the locked job");
    advance(&lock, &namespace, run, "read-application", "notify").await;
    lock.execute(
        &format!(
            "UPDATE {namespace}.jobs SET state='delivered',delivered_at=clock_timestamp(),dead_lettered_at=NULL
             WHERE run_id=$1 AND step='read-application'"
        ),
        &[&run],
    )
    .await
    .unwrap();
    lock.commit().await.unwrap();
    refused(waiting.await.unwrap().unwrap()).await;
    assert_eq!(
        jobs(&f).await,
        [
            job("due", "dead-lettered"),
            job("notify", "dead-lettered"),
            job("read-application", "delivered")
        ]
    );
    server.abort();
    drop(migration);
    f.stop().await;
}

/// Invalid operator reason codes, malformed operator references, and missing
/// required operator references answer 400 `request.reason-invalid` with a
/// JSON Pointer and value-free `detail` naming the failing member without
/// echoing caller input.
#[tokio::test]
async fn operator_reason_validation_returns_value_free_pointer_problems() {
    let f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "reason-validation-delayed");
    let (_, runtime, workflows) = f.runtime("reason-validation.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();
    let producer = f.token("producer-a", "owner-a", "coordinator:start");
    let operator = f.token("operator", "operator", "coordinator:operate");
    let input = json!({
        "applicationId": "00000000-0000-4000-8000-000000000001",
        "sendAfter": (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339(),
    });
    let (status, body) = start_run(&http, &origin, &producer, "reason-val-1", DELAYED, input).await;
    assert_eq!(status, 200, "{body}");
    let run = body["runId"].as_str().unwrap().to_owned();

    let assert_reason_invalid = |status: reqwest::StatusCode,
                                 body: Value,
                                 expected_pointer: &str,
                                 expected_member: &str,
                                 canary: Option<&str>,
                                 label: &str| {
        assert_eq!(status, 400, "{label}: {body}");
        assert_eq!(body["code"], "request.reason-invalid", "{label}: {body}");
        assert_eq!(body["pointer"], expected_pointer, "{label}: {body}");
        let detail = body["detail"].as_str().unwrap();
        assert!(
            detail.contains(expected_member),
            "{label}: detail `{detail}` did not name `{expected_member}`"
        );
        if let Some(canary) = canary {
            assert!(
                !body.to_string().contains(canary),
                "{label}: response echoed caller canary: {body}"
            );
        }
    };

    let code_canary = "secret-code-canary-987";
    let ref_canary = "Jane Doe secret-ref-canary-654";
    for route in [
        format!("/v1/runs/{run}/cancel"),
        format!("/v1/runs/{run}/retry-same"),
        format!("/v1/runs/{run}/reconcile"),
        "/v1/restore-hold".to_owned(),
        "/v1/release-restore-hold".to_owned(),
    ] {
        // Unknown reasonCode -> pointer /reasonCode, no canary echoed.
        let resp = http
            .post(format!("{origin}{route}"))
            .bearer_auth(&operator)
            .json(&json!({"reasonCode": code_canary, "operatorReference": "OPS-1"}))
            .send()
            .await
            .unwrap();
        assert_reason_invalid(
            resp.status(),
            resp.json().await.unwrap(),
            "/reasonCode",
            "reasonCode",
            Some(code_canary),
            &format!("bad code on {route}"),
        );

        // Invalid operatorReference -> pointer /operatorReference, no canary echoed.
        let resp = http
            .post(format!("{origin}{route}"))
            .bearer_auth(&operator)
            .json(&json!({"reasonCode": "incident", "operatorReference": ref_canary}))
            .send()
            .await
            .unwrap();
        assert_reason_invalid(
            resp.status(),
            resp.json().await.unwrap(),
            "/operatorReference",
            "operatorReference",
            Some("secret-ref-canary-654"),
            &format!("bad ref on {route}"),
        );

        // `other` without operatorReference -> pointer /operatorReference.
        let resp = http
            .post(format!("{origin}{route}"))
            .bearer_auth(&operator)
            .json(&json!({"reasonCode": "other"}))
            .send()
            .await
            .unwrap();
        assert_reason_invalid(
            resp.status(),
            resp.json().await.unwrap(),
            "/operatorReference",
            "operatorReference",
            None,
            &format!("other without ref on {route}"),
        );
    }

    // These routes take one reason code, or name the references that they take.
    for (action, payload, pointer, detail) in [
        (
            "resolve-follow-up",
            json!({"reasonCode": "incident", "operatorReference": "OPS-1"}),
            "/reasonCode",
            "reasonCode must be settled-out-of-band",
        ),
        (
            "settle-reminder",
            json!({"step": "due", "visit": 1, "reasonCode": "incident", "operatorReference": "OPS-1"}),
            "/reasonCode",
            "reasonCode must be settled-out-of-band",
        ),
        (
            "accept-late-decision",
            json!({"reasonCode": "incident", "operatorReference": "OPS-1"}),
            "/reasonCode",
            "reasonCode must be other",
        ),
        (
            "resolve-late-decision",
            json!({"outcomeReference": "OPS-1", "noticeReference": ref_canary}),
            "/noticeReference",
            "noticeReference must be 1 to 64",
        ),
        (
            "resolve-late-decision",
            json!({"outcomeReference": ref_canary, "noticeReference": "OPS-1"}),
            "/outcomeReference",
            "outcomeReference must be 1 to 64",
        ),
    ] {
        let resp = http
            .post(format!("{origin}/v1/runs/{run}/{action}"))
            .bearer_auth(&operator)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_reason_invalid(
            resp.status(),
            resp.json().await.unwrap(),
            pointer,
            detail,
            Some("secret-ref-canary-654"),
            &format!("{pointer} on {action}"),
        );
    }

    // Attestation-required deployment recovery routes require operatorReference
    // even for non-`other` reason codes.
    for (route, payload) in [
        (
            "/v1/release-restore-hold",
            json!({"reasonCode": "database-restore"}),
        ),
        (
            "/v1/complete-execution-recovery",
            json!({"reasonCode": "database-restore", "executionHistoryComplete": true, "priorDeploymentFenced": true}),
        ),
        (
            "/v1/release-admission-hold",
            json!({"reasonCode": "database-restore", "admissionHistoryComplete": true, "priorDeploymentFenced": true}),
        ),
    ] {
        let resp = http
            .post(format!("{origin}{route}"))
            .bearer_auth(&operator)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_reason_invalid(
            resp.status(),
            resp.json().await.unwrap(),
            "/operatorReference",
            "operatorReference",
            None,
            &format!("missing required ref on {route}"),
        );
    }

    // A non-`other` reason code without `operatorReference` succeeds on cancel
    // and writes an audit/v2 entry with clear `reasonCode` and no `reasonRef`.
    let audit = f.root_path.join("audit.jsonl");
    let before = fs::read_to_string(&audit).unwrap().lines().count();
    let resp = http
        .post(format!("{origin}/v1/runs/{run}/cancel"))
        .bearer_auth(&operator)
        .json(&json!({"reasonCode": "request-withdrawn"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let new_entries: Vec<Value> = fs::read_to_string(&audit)
        .unwrap()
        .lines()
        .skip(before)
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let cancel_request = new_entries
        .iter()
        .find(|entry| entry["phase"] == "request" && entry["record"]["action"] == "cancel")
        .expect("cancel request audit entry");
    assert_eq!(cancel_request["schema"], AUDIT_SCHEMA);
    assert_eq!(cancel_request["record"]["reasonCode"], "request-withdrawn");
    assert!(cancel_request["record"].get("operatorReference").is_none());
    assert!(cancel_request["record"].get("reasonRef").is_none());

    server.abort();
    drop(migration);
    f.stop().await;
}

struct HttpJsonResponse {
    status: u16,
    cache_control: Option<String>,
    content_type: Option<String>,
    body: Value,
}

impl HttpJsonResponse {
    async fn send(request: reqwest::RequestBuilder, case: &str) -> Self {
        let response = request
            .send()
            .await
            .unwrap_or_else(|_| panic!("{case}: HTTP request failed"));
        let status = response.status().as_u16();
        let header = |name| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(ToOwned::to_owned)
        };
        let (cache_control, content_type) = (header("cache-control"), header("content-type"));
        let bytes = response
            .bytes()
            .await
            .unwrap_or_else(|_| panic!("{case}: failed to read HTTP response body"));
        let body: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| panic!("{case}: HTTP response body was not valid JSON"));
        Self {
            status,
            cache_control,
            content_type,
            body,
        }
    }

    fn assert_problem(&self, status: u16, code: &str, case: &str) {
        assert!(
            self.status == status,
            "{case}: expected HTTP {status}, got {}",
            self.status
        );
        assert!(
            self.cache_control.as_deref() == Some("no-store")
                && self.content_type.as_deref() == Some("application/problem+json")
                && self.body["code"] == code,
            "{case}: expected no-store application/problem+json with code {code}"
        );
    }

    fn assert_ok_json(&self, expected: &Value, message: &str, case: &str) {
        assert!(
            self.status == 200,
            "{case}: expected HTTP 200, got {}",
            self.status
        );
        assert!(
            self.cache_control.as_deref() == Some("no-store"),
            "{case}: expected Cache-Control no-store"
        );
        assert!(self.body == *expected, "{case}: {message}");
    }
}

/// Record that the office finished its work, so the run can be erased.
async fn settle_handover(http: &reqwest::Client, origin: &str, operator: &str, run: &str) {
    let settled = http
        .post(format!("{origin}/v1/runs/{run}/resolve-follow-up"))
        .bearer_auth(operator)
        .json(&json!({"reasonCode":"settled-out-of-band","operatorReference":"office-1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(settled.status(), 200);
    let settled: Value = settled.json().await.unwrap();
    assert_eq!(settled["followUp"]["office"], "applications");
    assert!(settled["followUp"]["resolvedAt"].is_string());
    assert_eq!(settled["recovery"]["retryAuthorized"], true, "{settled}");
}

async fn post_retention(
    http: &reqwest::Client,
    origin: &str,
    credential: Option<&str>,
    raw_body: &str,
    case: &str,
) -> HttpJsonResponse {
    let mut request = http
        .post(format!("{origin}/v1/retention"))
        .header("content-type", "application/json")
        .body(raw_body.to_owned());
    if let Some(token) = credential {
        request = request.bearer_auth(token);
    }
    HttpJsonResponse::send(request, case).await
}

async fn prepare_cancelled_delayed_run(
    f: &TwoFlowFixture,
    http: &reqwest::Client,
    origin: &str,
    producer: &str,
    workflow_op: &str,
    seq: usize,
) -> (String, Uuid, String) {
    let key = format!("retention-http-{seq}");
    let input = json!({
        "applicationId": "00000000-0000-4000-8000-000000000001",
        "sendAfter": (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339(),
    });
    let (status, body) = start_run(http, origin, producer, &key, DELAYED, input).await;
    assert!(
        status == 200,
        "start run {key}: expected HTTP 200, got {status}"
    );
    let run_id = body["runId"]
        .as_str()
        .unwrap_or_else(|| panic!("start run {key}: missing runId"))
        .to_owned();
    let run_uuid: Uuid = run_id
        .parse()
        .unwrap_or_else(|_| panic!("start run {key}: invalid runId UUID"));
    let cancel = HttpJsonResponse::send(
        http.post(format!("{origin}/v1/runs/{run_id}/cancel"))
            .bearer_auth(workflow_op)
            .json(&json!({
                "reasonCode": "request-withdrawn",
                "operatorReference": format!("RETENTION-HTTP-{seq}"),
            })),
        &format!("cancel run {key}"),
    )
    .await;
    assert!(
        cancel.status == 200 && cancel.body["state"] == "cancelled",
        "cancel run {key}: expected HTTP 200 cancelled state (got {})",
        cancel.status
    );
    settle_handover(http, origin, workflow_op, &run_id).await;
    let cutoff = database_clock::retention_cutoff(&f.admin)
        .await
        .to_rfc3339();
    (run_id, run_uuid, cutoff)
}

async fn run_payload_erased(f: &TwoFlowFixture, run_id: Uuid, case: &str) -> bool {
    f.admin
        .query_one(
            &format!(
                "SELECT payload_erased_at IS NOT NULL FROM {}.runs WHERE run_id=$1",
                f.namespace
            ),
            &[&run_id],
        )
        .await
        .unwrap_or_else(|_| panic!("{case}: failed to query payload_erased_at"))
        .get(0)
}

async fn assert_run_inspect_erased(
    http: &reqwest::Client,
    origin: &str,
    workflow_op: &str,
    run_id: &str,
    expected_erased: bool,
    case: &str,
) {
    let inspect = HttpJsonResponse::send(
        http.get(format!("{origin}/v1/runs/{run_id}/inspect"))
            .bearer_auth(workflow_op),
        case,
    )
    .await;
    let reason = if expected_erased {
        "payload-erased"
    } else {
        "cancelled"
    };
    assert!(
        inspect.status == 200 && inspect.body["recovery"]["reason"] == reason,
        "{case}: expected HTTP 200 inspect recovery.reason={reason} (got {})",
        inspect.status
    );
}

fn assert_retention_audit_counts(
    audit_path: &std::path::Path,
    expected_preview_pairs: usize,
    expected_erase_pairs: usize,
    case: &str,
) {
    for (action, expected_pairs) in [
        ("retention-preview", expected_preview_pairs),
        ("retention", expected_erase_pairs),
    ] {
        let entries = audit_entries_for_action(audit_path, action, true)
            .unwrap_or_else(|error| panic!("{case}: {error}"));
        assert!(
            entries.len() == expected_pairs * 2,
            "{case}: expected {} {action} audit entries, got {}",
            expected_pairs * 2,
            entries.len()
        );
        for pair in entries.chunks_exact(2) {
            let (req, resp) = (&pair[0], &pair[1]);
            assert!(
                req["schema"] == AUDIT_SCHEMA
                    && resp["schema"] == AUDIT_SCHEMA
                    && req["phase"] == "request"
                    && resp["phase"] == "response"
                    && req["correlation"]
                        .as_str()
                        .is_some_and(|id| !id.is_empty() && resp["correlation"] == id)
                    && resp["record"]["outcome"] == "accepted",
                "{case}: {action} audit pair did not record accepted request/response with shared correlation"
            );
        }
    }
}

/// Run `coordinatorctl retain` against the live service.
async fn retain_cli(f: &TwoFlowFixture, origin: &str, before: &str, apply: bool) -> Value {
    let runtime = f.root_path.join("retention-http.yaml");
    let token = f.root_path.join("retention-token");
    let mut args = vec!["retain", "--before", before, "--url", origin];
    args.extend(["--token-file", token.to_str().unwrap()]);
    if apply {
        args.push("--apply");
    }
    let args: Vec<String> = args.into_iter().map(ToOwned::to_owned).collect();
    // The service runs on this runtime, so the process must not block it.
    tokio::task::spawn_blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        local_cli_args(&runtime, &args, true)
    })
    .await
    .unwrap()
}

/// Real HTTP `POST /v1/retention` enforces deployment recovery authorization
/// before JSON parsing, rejects unknown/duplicate/non-boolean `dryRun` values
/// (including `null`) with 400 `request.invalid` without erasing, answers
/// exact `{"dryRun":true,"eligible":N}` on `dryRun: true` without erasing, and
/// erases with exact `{"erased":N}` when `dryRun` is omitted or `false`.
/// `coordinatorctl retain` previews by default and erases only with `--apply`.
#[tokio::test]
async fn retention_http_preview_erase_and_strict_dry_run_parsing() {
    let mut f = TwoFlowFixture::start().await;
    f.doc["deployment"]["operatorProfiles"] = json!(["operator", "deployment-operator"]);
    f.doc["deployment"]["recoveryProfiles"] = json!(["deployment-operator"]);
    f.workflow_profiles.insert(
        DELAYED.to_owned(),
        (
            vec!["producer-a".to_owned()],
            vec!["operator-a".to_owned(), "operator".to_owned()],
            vec!["operator-a".to_owned()],
        ),
    );
    let delayed = f.pin(&f.delayed_project, "retention-http-delayed");
    let (_, runtime, workflows) = f.runtime("retention-http.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true)
        .await
        .unwrap_or_else(|error| panic!("open_ctl failed: {}", error.code));
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap_or_else(|error| panic!("deployment apply failed: {}", error.code));
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = registry_platform_httputil::reqwest_client();
    let audit_path = f.root_path.join("audit.jsonl");

    let producer_a = f.token("producer-a", "owner-a", "coordinator:start");
    let read_only_op = f.token("operator", "operator", "coordinator:operate");
    let workflow_op = f.token("operator-a", "operator-a", "coordinator:operate");
    let deployment_op = f.token(
        "deployment-operator",
        "deployment-operator",
        "coordinator:operate",
    );
    let op = Some(deployment_op.as_str());

    let (run_1_id, run_1_uuid, cutoff_1_iso) =
        prepare_cancelled_delayed_run(&f, &http, &origin, &producer_a, &workflow_op, 1).await;
    assert!(
        !run_payload_erased(&f, run_1_uuid, "run-1-initial").await,
        "run-1-initial: terminal payload must start un-erased"
    );

    let body_with = |extra: &str| format!(r#"{{"before":"{cutoff_1_iso}","limit":100,{extra}}}"#);

    // Unauthorized callers must be refused before JSON body parsing.
    let unauth_payloads = [
        ("valid-dry-run-true", body_with(r#""dryRun":true"#)),
        ("malformed-json", "{".to_owned()),
        ("unknown-field", body_with(r#""dryRun":true,"extra":true"#)),
        (
            "duplicate-dry-run",
            body_with(r#""dryRun":true,"dryRun":false"#),
        ),
        ("null-dry-run", body_with(r#""dryRun":null"#)),
        ("string-dry-run", body_with(r#""dryRun":"true""#)),
    ];
    for (role, credential) in [
        ("unauthenticated", None),
        ("requester", Some(producer_a.as_str())),
        ("deployment-operator-only", Some(read_only_op.as_str())),
        ("workflow-recovery-only", Some(workflow_op.as_str())),
    ] {
        let (status, code) = if credential.is_none() {
            (401, "authentication.refused")
        } else {
            (403, "operation.not-authorized")
        };
        for (payload_case, raw_body) in &unauth_payloads {
            let case = format!("unauth-{role}-{payload_case}");
            post_retention(&http, &origin, credential, raw_body, &case)
                .await
                .assert_problem(status, code, &case);
        }
    }
    assert!(
        !run_payload_erased(&f, run_1_uuid, "after-unauth-refusals").await,
        "after-unauth-refusals: unauthorized calls must never erase"
    );
    assert_retention_audit_counts(&audit_path, 0, 0, "after-unauth-refusals");

    // Authorized malformed, unknown, duplicate, and non-boolean `dryRun`
    // inputs (including `null`) return 400 `request.invalid` and never erase.
    for (case, extra) in [
        (
            "unknown-field-with-dry-run",
            r#""dryRun":true,"extra":true"#,
        ),
        (
            "duplicate-dry-run-true-false",
            r#""dryRun":true,"dryRun":false"#,
        ),
        (
            "duplicate-dry-run-false-true",
            r#""dryRun":false,"dryRun":true"#,
        ),
        ("nonbool-dry-run-null", r#""dryRun":null"#),
        ("nonbool-dry-run-string-true", r#""dryRun":"true""#),
        ("nonbool-dry-run-string-false", r#""dryRun":"false""#),
        ("nonbool-dry-run-int-one", r#""dryRun":1"#),
        ("nonbool-dry-run-int-zero", r#""dryRun":0"#),
        ("nonbool-dry-run-object", r#""dryRun":{}"#),
        ("nonbool-dry-run-array", r#""dryRun":[]"#),
    ] {
        let raw_body = body_with(extra);
        post_retention(&http, &origin, op, &raw_body, case)
            .await
            .assert_problem(400, "request.invalid", case);
        assert!(
            !run_payload_erased(&f, run_1_uuid, case).await,
            "{case}: rejected request must never erase"
        );
    }
    assert_retention_audit_counts(&audit_path, 0, 0, "after-invalid-dry-run-cases");

    // Authorized `dryRun: true` previews exact `{"dryRun":true,"eligible":1}`
    // without erasing and audits `retention-preview`; both omitted `dryRun`
    // and explicit `dryRun: false` erase with exact `{"erased":1}` and audit
    // `retention`.
    let expected_preview = json!({"dryRun": true, "eligible": 1});
    let expected_erase = json!({"erased": 1});
    let mut prepared = Some((run_1_id, run_1_uuid, cutoff_1_iso));
    for (index, (label, dry_run_flag)) in [("omitted", None), ("explicit-false", Some(false))]
        .into_iter()
        .enumerate()
    {
        let seq = index + 1;
        let (run_id, run_uuid, cutoff_iso) = match prepared.take() {
            Some(run) => run,
            None => {
                prepare_cancelled_delayed_run(&f, &http, &origin, &producer_a, &workflow_op, seq)
                    .await
            }
        };

        let preview_case = format!("authorized-dry-run-preview-{label}");
        let preview_body = json!({"before": cutoff_iso, "limit": 100, "dryRun": true}).to_string();
        post_retention(&http, &origin, op, &preview_body, &preview_case)
            .await
            .assert_ok_json(
                &expected_preview,
                r#"expected exact preview object {"dryRun":true,"eligible":1}"#,
                &preview_case,
            );
        assert!(
            !run_payload_erased(&f, run_uuid, &preview_case).await,
            "{preview_case}: dryRun preview must not erase payload"
        );
        assert_run_inspect_erased(&http, &origin, &workflow_op, &run_id, false, &preview_case)
            .await;
        assert_retention_audit_counts(&audit_path, seq, seq - 1, &preview_case);

        let erase_case = format!("authorized-erase-{label}");
        let erase_body = match dry_run_flag {
            None => json!({"before": cutoff_iso, "limit": 100}),
            Some(flag) => json!({"before": cutoff_iso, "limit": 100, "dryRun": flag}),
        }
        .to_string();
        post_retention(&http, &origin, op, &erase_body, &erase_case)
            .await
            .assert_ok_json(
                &expected_erase,
                r#"expected exact erase object {"erased":1}"#,
                &erase_case,
            );
        assert!(
            run_payload_erased(&f, run_uuid, &erase_case).await,
            "{erase_case}: erase must remove eligible payload"
        );
        assert_run_inspect_erased(&http, &origin, &workflow_op, &run_id, true, &erase_case).await;
        assert_retention_audit_counts(&audit_path, seq, seq, &erase_case);
    }

    // The command reaches one run. Another ended after the cutoff and a third
    // still waits, so neither is eligible.
    private(
        &f.root_path.join("retention-token"),
        deployment_op.as_bytes(),
    );
    let (_, eligible, cutoff) =
        prepare_cancelled_delayed_run(&f, &http, &origin, &producer_a, &workflow_op, 3).await;
    let (_, later, _) =
        prepare_cancelled_delayed_run(&f, &http, &origin, &producer_a, &workflow_op, 4).await;
    let input = json!({
        "applicationId": "00000000-0000-4000-8000-000000000001",
        "sendAfter": (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339(),
    });
    let (status, body) =
        start_run(&http, &origin, &producer_a, "retention-cli", DELAYED, input).await;
    assert_eq!(status, 200);
    let waiting: Uuid = body["runId"].as_str().unwrap().parse().unwrap();
    for apply in [false, true] {
        let case = format!("cli-apply-{apply}");
        let report = retain_cli(&f, &origin, &cutoff, apply).await;
        assert_eq!(report["applied"], apply, "{case}");
        let (count, absent) = if apply {
            ("erased", "eligible")
        } else {
            ("eligible", "erased")
        };
        assert_eq!(report[count], 1, "{case}");
        assert!(report.get(absent).is_none(), "{case}");
        for (run, erased) in [(eligible, apply), (later, false), (waiting, false)] {
            assert_eq!(run_payload_erased(&f, run, &case).await, erased, "{case}");
        }
        assert_retention_audit_counts(&audit_path, 3, 2 + usize::from(apply), &case);
    }

    server.abort();
    assert!(
        server.await.is_err_and(|error| error.is_cancelled()),
        "expected cancelled server task"
    );
    drop(migration);
    f.stop().await;
}

/// Readiness (`/ready`) and `deployment-status` read live definitions without
/// taking `admission_lock`, while admission (`POST /v1/runs`) sets a bounded
/// `SET LOCAL lock_timeout` before waiting on `admission_lock` so it fails fast
/// with `503` under lock saturation instead of exhausting the connection pool.
#[tokio::test]
async fn readiness_status_and_admission_fail_fast_under_held_admission_lock() {
    let f = TwoFlowFixture::start().await;
    let delayed = f.pin(&f.delayed_project, "lock-timeout-delayed");
    let (path, runtime, workflows) = f.runtime("lock-timeout.yaml", json!([delayed]));
    let migration = deployment::open_ctl(&runtime, true).await.unwrap();
    deployment::apply(&migration, &runtime, &workflows, &[], None)
        .await
        .unwrap();
    let (origin, server) = serve_runtime(&runtime, &workflows).await;
    let http = reqwest::Client::new();
    let producer = f.token("producer-a", "owner-a", "coordinator:start");
    let input = json!({
        "applicationId": "00000000-0000-4000-8000-000000000001",
        "sendAfter": (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339(),
    });

    let (mut locker, locker_connection) =
        tokio_postgres::connect(&f.database, tokio_postgres::NoTls)
            .await
            .unwrap();
    let locker_task = tokio::spawn(async move {
        let _ = locker_connection.await;
    });
    let lock = locker.transaction().await.unwrap();
    lock.query_one(
        &format!(
            "SELECT id FROM {}.admission_lock WHERE id FOR UPDATE",
            f.namespace
        ),
        &[],
    )
    .await
    .unwrap();

    // `/ready` runs its binding scan in a lock-free `REPEATABLE READ READ ONLY`
    // transaction, so it stays 200 without blocking on `admission_lock`.
    let started = std::time::Instant::now();
    let ready = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        http.get(format!("{origin}/ready")).send(),
    )
    .await
    .expect("/ready must not hang under held admission_lock")
    .unwrap();
    assert_eq!(ready.status(), 200);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "/ready took {:?}",
        started.elapsed()
    );

    // `deployment-status` also runs lock-free `REPEATABLE READ READ ONLY` so
    // it observes status immediately without competing for `admission_lock`.
    let started = std::time::Instant::now();
    let status_store = deployment::open_ctl(&runtime, false).await.unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        deployment::check_status(&status_store, &runtime, &workflows),
    )
    .await
    .expect("deployment-status must not hang under held admission_lock")
    .expect("lock-free deployment-status must succeed while admission_lock is held");
    assert!(started.elapsed() < std::time::Duration::from_secs(2));

    // HTTP admission (`POST /v1/runs`) must fail fast with 503 instead of
    // holding a pool slot indefinitely.
    let started = std::time::Instant::now();
    let (status, body) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        start_run(
            &http,
            &origin,
            &producer,
            "locked-start",
            DELAYED,
            input.clone(),
        ),
    )
    .await
    .expect("admission must not hang under held admission_lock");
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["code"], "service.unavailable", "{body}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));

    lock.rollback().await.unwrap();
    drop(locker);
    locker_task.await.unwrap();

    // After releasing `admission_lock`, `deployment-status` and admission recover.
    deployment::check_status(&status_store, &runtime, &workflows)
        .await
        .unwrap();
    drop(status_store);
    drop(migration);
    assert_eq!(
        local_cli(&path, "deployment-status", true)["outcome"],
        "checked"
    );
    let (status, body) =
        start_run(&http, &origin, &producer, "unlocked-start", DELAYED, input).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["state"], "running", "{body}");

    server.abort();
    let _ = server.await;
    f.stop().await;
}
