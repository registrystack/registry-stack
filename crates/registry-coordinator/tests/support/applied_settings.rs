// SPDX-License-Identifier: Apache-2.0
//! `apply` records the connection settings. A process with other settings
//! serves nothing, claims nothing and ends no case.
use super::*;
#[path = "held_start.rs"]
mod held_start;
use registry_coordinator::worker::Worker;
use std::{path::PathBuf, time::Duration};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const BILLS: &str = "fee-bill";
const REFUSAL: &str = "settings-not-applied: Coordinator is not serving. The connections in its runtime.yaml (address, client, scopes or limits) are not the ones that were last applied to this database. No case was ended because of this.\nIf you changed runtime.yaml on purpose, run \"coordinatorctl plan\" and then \"coordinatorctl apply\" with this same file, and start Coordinator again. With the Helm chart, these are the Jobs \"plan\" and \"apply\" of coordinator.operation. If you did not change it, this is the wrong file or a second Coordinator: stop it and do not run apply.";
const WARNING: &str = "The connections are not the ones that were last applied. Coordinator will not start without the hold until `apply` ran.";
const FINDING: &str = "coordinator.deployment.settings-not-applied";

/// One runtime file with its own listener and audit file, as every process has.
struct File {
    path: PathBuf,
    runtime: Arc<RuntimeConfig>,
    workflows: Arc<deployment::Workflows>,
    origin: String,
}

/// A deployment that sends each case to one outside service. A file can name
/// the service that belongs to it, or another one that would answer as well.
struct Site {
    f: TwoFlowFixture,
    http: reqwest::Client,
    pin: Value,
    service: MockServer,
    other: MockServer,
}

impl Site {
    async fn start() -> Self {
        let mut f = TwoFlowFixture::start().await;
        let service = outside().await;
        let other = outside().await;
        let mut authorization = f.doc["connections"]["applications"]["authorization"].clone();
        authorization["tokenEndpoint"] = json!(format!("{}/token", service.uri()));
        f.doc["connections"]["payments"] = json!({
            "type": "external-http",
            "baseUrl": service.uri(),
            "paths": ["bills/status"],
            "commandPath": "bills",
            "authorization": authorization,
            "responseSchema": {"type": "object", "required": ["status", "body"]},
        });
        let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/external-command");
        let pin = f.pin(&project, "bills");
        Self {
            f,
            http: registry_platform_httputil::reqwest_client(),
            pin,
            service,
            other,
        }
    }

    fn file(&mut self, name: &str) -> File {
        let port = next_service_port();
        self.f.doc["deployment"]["listener"]["bind"] = json!(format!("127.0.0.1:{port}"));
        self.f.doc["deployment"]["auditFile"] =
            json!(self.f.root_path.join(format!("{name}-audit.jsonl")));
        let (path, runtime, workflows) = self
            .f
            .runtime(&format!("{name}.yaml"), json!([self.pin.clone()]));
        File {
            path,
            runtime,
            workflows,
            origin: format!("http://127.0.0.1:{port}"),
        }
    }

    /// The same file, but its connection goes to the other service.
    fn file_with_other_settings(&mut self, name: &str) -> File {
        let own = self.f.doc["connections"]["payments"]["baseUrl"].take();
        self.f.doc["connections"]["payments"]["baseUrl"] = json!(self.other.uri());
        let file = self.file(name);
        self.f.doc["connections"]["payments"]["baseUrl"] = own;
        file
    }

    /// What `apply` recorded, and how often it ran.
    async fn recorded(&self) -> (Option<String>, i64) {
        let row = self
            .f
            .admin
            .query_one(
                &format!(
                    "SELECT active_settings FROM {}.control WHERE id",
                    self.f.namespace
                ),
                &[],
            )
            .await
            .unwrap();
        (row.get(0), self.f.activations().await)
    }

    /// Admit `count` due cases through the API of `file`, which has no worker.
    async fn admit(&self, file: &File, count: usize) -> Vec<Uuid> {
        let (origin, router) = serve_runtime(&file.runtime, &file.workflows).await;
        let mut runs = Vec::new();
        for _ in 0..count {
            let (status, body) = self.start_case(&origin).await;
            assert_eq!(status, 200, "{body}");
            runs.push(Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap());
        }
        router.abort();
        let _ = router.await;
        runs
    }

    async fn start_case(&self, origin: &str) -> (u16, Value) {
        let key = Uuid::new_v4().to_string();
        start_run(
            &self.http,
            origin,
            &self
                .f
                .token("producer-wide", "owner-wide", "coordinator:start"),
            &key,
            BILLS,
            json!({"applicationId": key, "amount": 2500}),
        )
        .await
    }

    /// No case was claimed, sent or ended.
    async fn assert_untouched(&self, runs: &[Uuid]) {
        for run in runs {
            let (state, failure, step, job, attempt, prepared, uncertain) =
                self.f.run_progress(*run).await;
            assert_eq!(
                (state.as_str(), failure, step.as_str(), job.as_str()),
                ("running", None, "create", "pending")
            );
            assert_eq!((attempt, prepared, uncertain), (0, false, false));
        }
    }

    async fn await_finished(&self, runs: &[Uuid]) {
        for run in runs {
            tokio::time::timeout(Duration::from_secs(20), async {
                while self.f.run_progress(*run).await.0 != "finished" {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the case finishes");
        }
    }

    async fn stop(self) {
        self.f.stop().await;
    }
}

async fn outside() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"access_token": "synthetic", "token_type": "Bearer", "expires_in": 300}),
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/bills"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"billId": "bill-7"})))
        .mount(&server)
        .await;
    server
}

async fn bills(server: &MockServer) -> usize {
    let requests = server.received_requests().await.unwrap();
    requests
        .iter()
        .filter(|request| request.url.path() == "/bills")
        .count()
}

/// One real process of the service, with everything it wrote to its log.
struct Process {
    child: ServiceProcess,
    lines: tokio::sync::mpsc::UnboundedReceiver<String>,
    seen: Vec<String>,
}

impl Process {
    fn spawn(file: &File, options: &[&str]) -> Self {
        let mut child = ServiceProcess(
            std::process::Command::new(env!("CARGO_BIN_EXE_coordinator"))
                .arg("--runtime-config")
                .arg(&file.path)
                .args(options)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let lines = stderr_lines(&mut child);
        Self {
            child,
            lines,
            seen: Vec::new(),
        }
    }

    async fn serving(file: &File, options: &[&str]) -> Self {
        let mut process = Self::spawn(file, options);
        await_service_start(&mut process.lines, &mut process.seen).await;
        process
    }

    /// The log of a process that ended by itself, with exit code 1.
    async fn refused(mut self) -> String {
        let status = await_service_exit(&mut self.child).await;
        while let Some(line) = self.lines.recv().await {
            self.seen.push(line);
        }
        assert_eq!(status.code(), Some(1), "{:#?}", self.seen);
        self.seen.join("\n")
    }

    async fn stop(mut self) {
        stop_service(&mut self.child).await;
    }
}

/// The refusal is the last thing in the log. The whole text is compared, so it
/// shows no connection and no value.
fn assert_refusal(log: &str) {
    assert!(log.ends_with(REFUSAL), "{log}");
}

#[tokio::test]
async fn a_start_with_settings_that_were_not_applied_is_refused_when_no_case_is_open() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let recorded = site.recorded().await;
    assert!(recorded.0.is_some());
    for _ in 0..2 {
        let log = Process::spawn(&other, &[]).refused().await;
        assert_refusal(&log);
        assert!(!log.contains("serving Registry Coordinator"), "{log}");
        assert_eq!(site.recorded().await, recorded);
    }
    Process::serving(&applied, &[]).await.stop().await;
    site.stop().await;
}

#[tokio::test]
async fn a_process_with_other_settings_never_claims_and_ends_no_case() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let runs = site.admit(&applied, 6).await;

    // With a case open on the applied connections, a start names that case.
    let log = Process::spawn(&other, &[]).refused().await;
    assert!(log.contains("live-binding-conflict"), "{log}");
    site.assert_untouched(&runs).await;

    // A process that runs already is refused in each of its transactions.
    let store = deployment::open_serving(&other.runtime, &other.workflows, false)
        .await
        .unwrap();
    let worker = Worker::new(
        store.clone(),
        Arc::new(HttpAdapters::new(&other.runtime).unwrap()),
    );
    for _ in &runs {
        assert_eq!(worker.tick().await.unwrap_err().code, "worker-unavailable");
    }
    let state = store_http_state(store, &other.runtime, &other.workflows).await;
    let (origin, router) = serve_fixture(state).await;
    let (status, refused) = site.start_case(&origin).await;
    assert_eq!(
        (status, refused["code"].as_str()),
        (409, Some("deployment.refused")),
        "{refused}"
    );
    let ready = site.http.get(format!("{origin}/ready")).send().await;
    assert_eq!(ready.unwrap().status(), 503);
    router.abort();
    site.assert_untouched(&runs).await;

    let process = Process::serving(&applied, &[]).await;
    site.await_finished(&runs).await;
    process.stop().await;
    assert_eq!(bills(&site.service).await, runs.len());
    assert_eq!(bills(&site.other).await, 0);
    site.stop().await;
}

/// A process for recovery compares no settings, so it must never claim, not even
/// after the hold is released. It has to restart before it serves.
#[tokio::test]
async fn a_recovery_only_store_never_claims() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let runs = site.admit(&applied, 1).await;
    for file in [&applied, &other] {
        let store = deployment::open_serving(&file.runtime, &file.workflows, true)
            .await
            .unwrap();
        let adapters = Arc::new(HttpAdapters::new(&file.runtime).unwrap());
        let refused = Worker::new(store, adapters).tick().await.unwrap_err();
        assert_eq!(refused.code, "recovery-only");
        site.assert_untouched(&runs).await;
    }
    assert_eq!(bills(&site.service).await, 0);
    assert_eq!(bills(&site.other).await, 0);
    site.stop().await;
}

/// The process polls as it starts and then every five seconds, so its next
/// poll finds both the other settings and a case that is due.
#[tokio::test]
async fn a_running_process_stops_before_its_next_claim_when_apply_records_other_settings() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let running = Process::serving(&applied, &["--poll-ms", "5000"]).await;
    probe_service_readiness(&site.http, &applied.origin, Duration::from_secs(10))
        .await
        .unwrap();

    local_cli(&other.path, "apply", true);
    let admitting = site.file_with_other_settings("admitting");
    let runs = site.admit(&admitting, 1).await;
    let log = running.refused().await;
    assert!(log.contains("worker-unavailable"), "{log}");
    assert!(!log.contains("worker loop resumed"), "{log}");
    assert_refusal(&log);
    site.assert_untouched(&runs).await;

    let process = Process::serving(&other, &[]).await;
    site.await_finished(&runs).await;
    process.stop().await;
    assert_eq!(bills(&site.service).await, 0);
    assert_eq!(bills(&site.other).await, 1);
    site.stop().await;
}

#[tokio::test]
async fn a_changed_address_starts_after_apply_without_waiting_for_a_killed_process() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let mut killed = Process::serving(&applied, &[]).await;
    killed.child.kill().unwrap();
    killed.child.wait().unwrap();
    local_cli(&other.path, "apply", true);
    Process::serving(&other, &[]).await.stop().await;
    site.stop().await;
}

#[tokio::test]
async fn apply_with_other_settings_and_an_open_case_records_nothing() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let runs = site.admit(&applied, 1).await;
    let recorded = site.recorded().await;
    let refused = local_cli(&other.path, "apply", false);
    assert_eq!(
        refused["diagnostics"][0]["code"],
        "coordinator.command.live-binding-conflict"
    );
    assert_eq!(site.recorded().await, recorded);
    let process = Process::serving(&applied, &[]).await;
    site.await_finished(&runs).await;
    process.stop().await;
    site.stop().await;
}

#[tokio::test]
async fn a_new_signing_key_or_an_unused_connection_needs_no_apply() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    local_cli(&applied.path, "apply", true);
    private(
        &site.f.root_path.join("reader-jwk"),
        registry_platform_testing::fixtures::ED25519_ROTATED_PRIVATE_JWK.as_bytes(),
    );
    let mut unused = site.f.doc["connections"]["payments"].clone();
    unused["baseUrl"] = json!(site.other.uri());
    site.f.doc["connections"]["payments-next"] = unused;
    let changed = site.file("changed");
    Process::serving(&changed, &[]).await.stop().await;
    site.stop().await;
}

#[tokio::test]
async fn a_held_or_recovery_only_start_with_other_settings_serves_warns_and_claims_nothing() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let runs = site.admit(&applied, 1).await;

    let recovering = Process::serving(&applied, &["--recovery-only"]).await;
    assert!(!recovering.seen.iter().any(|line| line.contains(WARNING)));
    recovering.stop().await;

    let recovering = Process::serving(&other, &["--recovery-only"]).await;
    let warned = recovering
        .seen
        .iter()
        .filter(|line| line.contains(WARNING))
        .count();
    assert_eq!(warned, 1, "{:#?}", recovering.seen);
    let health = site.http.get(format!("{}/health", other.origin)).send();
    assert!(health.await.unwrap().status().is_success());
    // Longer than an ordinary process takes to claim a case that is due.
    tokio::time::sleep(Duration::from_secs(2)).await;
    site.assert_untouched(&runs).await;
    recovering.stop().await;
    site.stop().await;
}

#[tokio::test]
async fn deployment_status_warns_also_when_open_cases_conflict() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let status = local_cli(&applied.path, "deployment-status", true);
    assert_eq!(status["diagnostics"], json!([]));

    let status = local_cli(&other.path, "deployment-status", true);
    assert_eq!(status["diagnostics"][0]["code"], FINDING);
    assert_eq!(status["diagnostics"][0]["message"], WARNING);
    assert!(!status.to_string().contains(&site.other.uri()));

    let runs = site.admit(&applied, 1).await;
    let status = local_cli(&other.path, "deployment-status", false);
    assert_eq!(
        status["diagnostics"][0]["code"],
        "coordinator.command.live-binding-conflict"
    );
    assert_eq!(status["diagnostics"][1]["code"], FINDING);
    assert_eq!(status["conflictingRuns"]["runIds"], json!(runs));
    site.stop().await;
}

#[tokio::test]
async fn plan_says_that_settings_changed_and_shows_no_value() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    let changed = |report: &Value| report["settingsChanged"].clone();

    let initial = local_cli(&applied.path, "plan", true);
    assert_eq!(changed(&initial), Value::Null);
    local_cli(&applied.path, "apply", true);
    let same = local_cli(&applied.path, "plan", true);
    assert_eq!(changed(&same), json!(false));
    assert_eq!(same["appliesUnattended"], true, "{same:#}");
    let status = local_cli(&applied.path, "deployment-status", true);
    assert_eq!(changed(&status), json!(false));

    let recorded = site.recorded().await;
    let planned = local_cli(&other.path, "plan", true);
    assert_eq!(changed(&planned), json!(true));
    assert_eq!(planned["workflows"][0]["change"], "unchanged");
    assert_eq!(planned["appliesUnattended"], false);
    assert_eq!(
        planned["unattendedReasons"],
        json!([{
            "code": "coordinator.unattended.settings-changed",
            "path": "settingsChanged",
            "message": "apply would record other settings (address, client, scopes or limits) for the connections that the workflows use; a running process that has the old ones then stops"
        }])
    );
    let status = local_cli(&other.path, "deployment-status", true);
    assert_eq!(changed(&status), json!(true));
    assert_eq!(site.recorded().await, recorded);

    local_cli(&other.path, "apply", true);
    let journal = fs::read_to_string(site.f.root_path.join("other-audit.apply.jsonl")).unwrap()
        + &fs::read_to_string(site.f.root_path.join("applied-audit.apply.jsonl")).unwrap();
    assert_eq!(journal.matches("\"settingsChanged\":true").count(), 1);
    assert_eq!(journal.matches("\"settingsChanged\":null").count(), 1);
    let marks = [recorded.0.unwrap(), site.recorded().await.0.unwrap()];
    for text in [planned.to_string(), status.to_string(), journal] {
        assert!(!text.contains(&site.other.uri()), "{text}");
        assert!(!marks.iter().any(|mark| text.contains(mark)), "{text}");
    }
    site.stop().await;
}

#[tokio::test]
async fn the_runtime_login_cannot_change_the_recorded_settings() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    local_cli(&applied.path, "apply", true);
    let url = fs::read_to_string(site.f.root_path.join("runtime-url")).unwrap();
    let (runtime, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);
    let refused = runtime
        .execute(
            &format!(
                "UPDATE {}.control SET active_settings='synthetic'",
                site.f.namespace
            ),
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(
        refused.code(),
        Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
    );
    site.stop().await;
}

#[tokio::test]
#[ignore = "requires matching pg_dump and psql; run products/coordinator/scripts/test-restore.sh"]
async fn a_loaded_dump_keeps_the_applied_settings() {
    let dump_tool = std::env::var("COORDINATOR_PG_DUMP").unwrap_or_else(|_| "pg_dump".into());
    let psql_tool = std::env::var("COORDINATOR_PSQL").unwrap_or_else(|_| "psql".into());
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let recorded = site.recorded().await;
    let backup = site.f.root_path.join("settings.sql");
    // The grants stay in this dump, so no apply runs after it is loaded.
    let dump = postgres_tool::command(&dump_tool, &site.f.database)
        .args([
            "--no-password",
            "--no-owner",
            "--schema",
            &site.f.namespace,
            "--file",
        ])
        .arg(&backup)
        .output()
        .expect("start matching pg_dump");
    assert!(dump.status.success(), "isolated namespace backup failed");
    site.f
        .admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", site.f.namespace))
        .await
        .unwrap();
    let restore = postgres_tool::command(&psql_tool, &site.f.database)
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
    assert_eq!(site.recorded().await, recorded);
    assert_refusal(&Process::spawn(&other, &[]).refused().await);
    Process::serving(&applied, &[]).await.stop().await;
    site.stop().await;
}

#[tokio::test]
async fn an_empty_record_refuses_and_names_apply() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    local_cli(&applied.path, "apply", true);
    site.f
        .admin
        .batch_execute(&format!(
            "UPDATE {}.control SET active_settings=NULL",
            site.f.namespace
        ))
        .await
        .unwrap();
    assert_refusal(&Process::spawn(&applied, &[]).refused().await);
    local_cli(&applied.path, "apply", true);
    Process::serving(&applied, &[]).await.stop().await;
    site.stop().await;
}

/// The store of this worker compares no settings, so the case itself is the
/// only thing left that can notice the other connection.
#[tokio::test]
async fn a_case_with_another_binding_waits_for_a_person() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let run = site.admit(&applied, 1).await[0];
    let store = deployment::open(&applied.runtime, false).await.unwrap();
    let worker = |runtime: &RuntimeConfig| {
        Worker::new(store.clone(), Arc::new(HttpAdapters::new(runtime).unwrap()))
    };
    assert!(worker(&other.runtime).tick().await.unwrap());
    let (state, failure, step, _, _, prepared, uncertain) = site.f.run_progress(run).await;
    assert_eq!(
        (state.as_str(), failure.as_deref(), step.as_str()),
        ("attention", Some("binding-conflict"), "create")
    );
    assert_eq!((prepared, uncertain), (false, false));

    let definition = &applied.workflows.get(BILLS).unwrap().definition;
    let binding = applied
        .runtime
        .binding_digest_for(&definition.workflow)
        .unwrap();
    store.retry_same(run, &binding).await.unwrap();
    let worker = worker(&applied.runtime);
    while worker.tick().await.unwrap() {}
    assert_eq!(site.f.run_progress(run).await.0, "finished");
    assert_eq!(bills(&site.service).await, 1);
    assert_eq!(bills(&site.other).await, 0);
    drop((worker, store));
    site.stop().await;
}

/// A second process with a wrong address restarts in a loop, as a supervisor
/// would do it, while the good one is restarted under load.
#[tokio::test]
async fn two_processes_one_wrong_native() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut site = Site::start().await;
    let applied = site.file("applied");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let ended = Arc::new(AtomicBool::new(false));
    let wrong = tokio::spawn({
        let ended = ended.clone();
        async move {
            let mut refusals = 0;
            while !ended.load(Ordering::Relaxed) {
                let log = Process::spawn(&other, &[]).refused().await;
                // An open case on the applied connections gives the other code.
                assert!(
                    log.contains("settings-not-applied") || log.contains("live-binding-conflict"),
                    "{log}"
                );
                assert!(!log.contains("serving Registry Coordinator"), "{log}");
                refusals += 1;
            }
            refusals
        }
    });
    let mut runs = Vec::new();
    for _ in 0..4 {
        let good = Process::serving(&applied, &[]).await;
        for _ in 0..5 {
            let (status, body) = site.start_case(&applied.origin).await;
            assert_eq!(status, 200, "{body}");
            runs.push(Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap());
        }
        good.stop().await;
    }
    let good = Process::serving(&applied, &[]).await;
    site.await_finished(&runs).await;
    ended.store(true, Ordering::Relaxed);
    assert!(wrong.await.unwrap() > 0);
    good.stop().await;
    assert_eq!(bills(&site.service).await, runs.len());
    assert_eq!(bills(&site.other).await, 0);
    site.stop().await;
}

/// Two processes with the applied settings and one with other ones. Each sees
/// the same list, and so does the command for the time when nothing serves.
#[tokio::test]
async fn doctor_lists_two_processes_and_no_value_of_a_setting() {
    let mut site = Site::start().await;
    let applied = site.file("applied");
    let second = site.file("second");
    let other = site.file_with_other_settings("other");
    local_cli(&applied.path, "apply", true);
    let before = local_cli(&applied.path, "deployment-status", true);
    assert_eq!(before["processes"], json!([]), "{before}");

    let mut stores = Vec::new();
    for (file, recovery_only) in [(&applied, false), (&second, false), (&other, true)] {
        let store = deployment::open_serving(&file.runtime, &file.workflows, recovery_only)
            .await
            .unwrap();
        store.doctor().await.unwrap();
        stores.push(store);
    }
    let seen = |processes: &Value| {
        let mut seen: Vec<_> = processes
            .as_array()
            .unwrap()
            .iter()
            .map(|process| {
                assert_eq!(process["version"], env!("CARGO_PKG_VERSION"));
                assert!(process["connectedSince"].is_string(), "{process}");
                assert!(process["lastSeenSecondsAgo"].as_i64().unwrap() < 60);
                (
                    process["mode"].as_str().unwrap().to_owned(),
                    process["sameSettings"].as_bool().unwrap(),
                    process["thisProcess"].as_bool().unwrap(),
                )
            })
            .collect();
        seen.sort();
        seen
    };
    let row = |mode: &str, same: bool, this: bool| (mode.to_owned(), same, this);
    let doctor = serde_json::to_value(stores[0].doctor().await.unwrap()).unwrap();
    assert_eq!(
        seen(&doctor["processes"]),
        [
            row("recovery-only", false, false),
            row("serve", true, false),
            row("serve", true, true),
        ]
    );
    let status = local_cli(&applied.path, "deployment-status", true);
    assert_eq!(
        seen(&status["processes"]),
        [
            row("recovery-only", false, false),
            row("serve", true, false),
            row("serve", true, false),
        ]
    );

    // Every login of the server can read the names.
    let names: Vec<String> = site
        .f
        .admin
        .query(
            "SELECT DISTINCT application_name FROM pg_stat_activity
              WHERE datname=current_database() AND application_name LIKE 'coordinator/%'",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert!(names.len() >= 3, "{names:?}");
    let shown = format!("{} {} {names:?}", doctor["processes"], status["processes"]);
    let (mark, _) = site.recorded().await;
    let database = applied.runtime.deployment.as_ref().unwrap();
    for value in [
        mark.unwrap(),
        site.service.uri(),
        site.other.uri(),
        site.f.namespace.clone(),
        database.database_id.clone(),
    ] {
        assert!(!shown.contains(&value), "{value} in {shown}");
    }
    site.stop().await;
}
