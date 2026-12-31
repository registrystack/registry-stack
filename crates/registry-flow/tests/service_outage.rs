// SPDX-License-Identifier: Apache-2.0
//! The shipped worker and a database that waits, is away or was written by
//! an earlier version. Each test requires its own empty disposable PostgreSQL
//! database.

#[path = "support/machine.rs"]
mod machine;
use machine::{access, start, Service};
use registry_flow::{Admission, Status};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm, PrivateJwk};
use registry_platform_testing::ReservedPort;
use serde_json::{json, Value};
use std::{
    fs::File,
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};
use tokio::time::sleep;
use tokio_postgres::NoTls;

struct Office {
    dir: tempfile::TempDir,
    key: PrivateJwk,
    database: String,
    port: ReservedPort,
    client: reqwest::Client,
}

impl Office {
    /// The quote with a wait of 14 days before its end.
    fn install() -> Self {
        registry_platform_crypto::tls::install_default_provider().unwrap();
        let office = Self {
            dir: tempfile::tempdir().unwrap(),
            key: generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap(),
            database: std::env::var("FLOW_TEST_DATABASE_URL")
                .expect("dedicated fresh PostgreSQL 17 database"),
            port: ReservedPort::new(),
            // A probe opens its own connection. A kept one could hide a
            // listener that accepts nobody.
            client: registry_platform_httputil::reqwest_client_builder()
                .no_proxy()
                .pool_max_idle_per_host(0)
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
        };
        let root = office.dir.path();
        let package = root.join("package");
        let quote = registry_flow_core::load("../../products/flow/examples/quote").unwrap();
        let mut files = quote.sources().clone();
        files.retain(|name, _| !name.starts_with("examples/"));
        let process = files.get_mut("processes/quote.bpmn").unwrap();
        let text = std::str::from_utf8(process).unwrap();
        let edge = r#"<sequenceFlow id="s1" sourceRef="fee" targetRef="quoted"/>"#;
        assert!(text.contains(edge));
        *process = text.replace(edge,
            r#"<intermediateCatchEvent id="held"><timerEventDefinition><timeDuration>P14D</timeDuration></timerEventDefinition></intermediateCatchEvent>
            <sequenceFlow id="s1" sourceRef="fee" targetRef="held"/><sequenceFlow id="s2" sourceRef="held" targetRef="quoted"/>"#
        ).into_bytes();
        let digest = registry_flow_core::load_sources(files)
            .unwrap()
            .build(&package)
            .unwrap();
        let service = root.join("service.yaml");
        std::fs::write(&service, "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\nroles:\n  counter-intake:\n    actorKind: service\n    accessProfiles: {flow: [intake]}\n").unwrap();
        let config = json!({
            "apiVersion":"id.registrystack.org/formats/flow/runtime/v1alpha1","kind":"FlowRuntimeConfig",
            "secretProviders":{"environment":{}},
            "database":{"runtimeUrlRef":"secret:env/DATABASE","migrationUrlRef":"secret:env/DATABASE","transport":"loopback-plaintext"},
            "databaseId":"quote-demo","institution":"town","package":{"root":package,"expectedDigest":digest},
            "service":service,"listener":{"bind":office.port.address().to_string(),"tlsTermination":"development-loopback"},
            "authentication":{"issuer":"https://issuer.example/flow","audience":"registry-flow","jwksSource":{"type":"static","documentRef":"secret:env/JWKS"}},
            "clients":{"counter":{"role":"counter-intake","scopes":{"start":"start","read":"read-own"}}},
            "audit":{"hashKeyRef":"secret:env/AUDIT_KEY"},"auditFile":root.join("audit.jsonl"),
            "sweepSeconds":1,"maximumDelaySeconds":10,
            "retention":{"payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400}
        });
        std::fs::write(root.join("runtime.yaml"), config.to_string()).unwrap();
        office.run(&["migrate"]);
        let plan = office.run(&["plan"]);
        let approved = plan["planDigest"].as_str().unwrap();
        office.run(&["apply", "--approved-plan", approved, "--operator", "clerk"]);
        office
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_flow-runtime"));
        command
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["--posture", "development", "--runtime"])
            .arg(self.dir.path().join("runtime.yaml"))
            .env("DATABASE", &self.database)
            .env("JWKS", json!({"keys":[self.key.public()]}).to_string())
            .env("AUDIT_KEY", "synthetic-test-audit-key-for-outages");
        command
    }

    fn run(&self, args: &[&str]) -> Value {
        let out = self.command().args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    async fn serve(&self) -> (Service, PathBuf) {
        let log = self.dir.path().join("serve.jsonl");
        let mut command = self.command();
        command.stderr(File::create(&log).unwrap());
        let url = format!("{}/v1/capabilities", self.port.origin());
        (start(command, &url, &self.client).await, log)
    }

    async fn probe(&self, path: &str) -> u16 {
        let url = format!("{}{path}", self.port.origin());
        self.client.get(url).send().await.unwrap().status().as_u16()
    }

    fn filing(&self, key: &str) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}/v1/flows/quote/runs", self.port.origin()))
            .bearer_auth(access(&self.key, "start"))
            .header("Idempotency-Key", key)
            .json(&json!({"level":3}))
    }

    async fn waiting(&self, link: &str) {
        let began = Instant::now();
        loop {
            let status: Status = self
                .client
                .get(format!("{}{link}", self.port.origin()))
                .bearer_auth(access(&self.key, "read"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if status.state == "waiting" {
                assert_eq!(status.waiting_for.as_deref(), Some("timer"));
                return;
            }
            assert!(began.elapsed() < Duration::from_secs(30), "{status:?}");
            sleep(Duration::from_millis(200)).await;
        }
    }
}

async fn connect(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await.unwrap();
    tokio::spawn(connection);
    client
}

async fn waiting_statements(admin: &tokio_postgres::Client, wanted: i64) {
    let began = Instant::now();
    let waiting = "SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid=l.database
        WHERE d.datname=current_database() AND NOT l.granted";
    while admin
        .query_one(waiting, &[])
        .await
        .unwrap()
        .get::<_, i64>(0)
        < wanted
    {
        assert!(began.elapsed() < Duration::from_secs(20));
        sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_sweep_delays_neither_a_request_nor_the_stop() {
    let office = Office::install();
    let (mut service, _log) = office.serve().await;
    let admin = connect(&office.database).await;
    admin
        .batch_execute("BEGIN; LOCK TABLE registry_flow.flow_outbox IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    // The sweep runs every second and now waits for the table.
    waiting_statements(&admin, 1).await;
    assert_eq!(office.probe("/health").await, 200);
    let began = Instant::now();
    while office.probe("/ready").await != 200 {
        assert!(began.elapsed() < Duration::from_secs(20));
        sleep(Duration::from_millis(100)).await;
    }
    waiting_statements(&admin, 1).await;
    // An admission waits for the same table when the stop signal arrives.
    let filing = tokio::spawn(
        office
            .filing("open")
            .timeout(Duration::from_secs(30))
            .send(),
    );
    waiting_statements(&admin, 2).await;
    assert!(!filing.is_finished());
    assert!(Command::new("kill")
        .args(["-TERM", &service.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    let stopping = Instant::now();
    let ended = loop {
        if let Some(status) = service.0.try_wait().unwrap() {
            break status;
        }
        assert!(stopping.elapsed() < Duration::from_secs(10));
        sleep(Duration::from_millis(50)).await;
    };
    assert!(ended.success());
    assert!(filing.await.unwrap().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_worker_goes_on_by_itself_after_the_database_was_away() {
    let office = Office::install();
    let (mut service, log) = office.serve().await;
    let before: Admission = office
        .filing("before")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    office.waiting(&before.status_link).await;

    // The server refuses this database and ends its sessions, as it does
    // around a restart. The same server serves the other tests.
    let mut server = url::Url::parse(&office.database).unwrap();
    let name = server.path().trim_start_matches('/').to_owned();
    server.set_path("/postgres");
    let admin = connect(server.as_str()).await;
    let accept = |yes: bool| format!("ALTER DATABASE \"{name}\" ALLOW_CONNECTIONS {yes}");
    admin.batch_execute(&accept(false)).await.unwrap();
    admin
        .execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1",
            &[&name],
        )
        .await
        .unwrap();
    let away = Instant::now();
    while away.elapsed() < Duration::from_secs(8) {
        assert_eq!(office.probe("/health").await, 200);
        assert_eq!(office.probe("/ready").await, 503);
        assert!(service.0.try_wait().unwrap().is_none());
        sleep(Duration::from_millis(250)).await;
    }
    let said = |text: &str| {
        let log = std::fs::read_to_string(&log).unwrap();
        log.lines().filter(|line| line.contains(text)).count()
    };
    let failed = "The recovery sweep failed and will be repeated";
    let succeeds = "The recovery sweep succeeds again";
    while said(failed) == 0 {
        assert!(away.elapsed() < Duration::from_secs(30));
        sleep(Duration::from_millis(50)).await;
    }
    admin.batch_execute(&accept(true)).await.unwrap();
    let back = Instant::now();
    while office.probe("/ready").await != 200 {
        assert!(back.elapsed() < Duration::from_secs(15));
        sleep(Duration::from_millis(250)).await;
    }
    office.waiting(&before.status_link).await;
    // The client repeats a refused submission with the same key.
    let filing = Instant::now();
    let after: Admission = loop {
        let response = office.filing("after").send().await.unwrap();
        if response.status() == 202 {
            break response.json().await.unwrap();
        }
        assert!(filing.elapsed() < Duration::from_secs(15));
        sleep(Duration::from_millis(250)).await;
    };
    office.waiting(&after.status_link).await;

    // A run can move on before the sweep that started it has ended.
    let ended = Instant::now();
    while said(succeeds) == 0 {
        assert!(ended.elapsed() < Duration::from_secs(15));
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!((said(failed), said(succeeds)), (1, 1));
}

/// Every row of both schemas, whatever the tables are called.
async fn contents(db: &tokio_postgres::Client) -> Vec<(String, Option<String>)> {
    let mut contents = vec![];
    for table in db
        .query(
            "SELECT format('%I.%I',schemaname,tablename) FROM pg_tables
             WHERE schemaname IN ('registry_flow','registry_flow_engine') ORDER BY 1",
            &[],
        )
        .await
        .unwrap()
    {
        let table: String = table.get(0);
        let digest = format!("SELECT md5(string_agg(t::text,'|' ORDER BY t::text)) FROM {table} t");
        contents.push((table, db.query_one(&digest, &[]).await.unwrap().get(0)));
    }
    assert!(contents.len() > 10);
    contents
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ledger_of_an_earlier_interpreter_is_refused_unchanged() {
    let office = Office::install();
    let (service, _log) = office.serve().await;
    let run: Admission = office
        .filing("earlier")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    office.waiting(&run.status_link).await;
    drop(service);
    let plan = office.run(&["plan"]);
    let approved = plan["planDigest"].as_str().unwrap();
    let db = connect(&office.database).await;
    // An ended run counts as well.
    db.batch_execute("UPDATE registry_flow.flow_runs SET interpreter_version='2.0.0'")
        .await
        .unwrap();
    let audit = office.dir.path().join("audit.jsonl");
    let before = (contents(&db).await, std::fs::read(&audit).unwrap());
    for command in [
        &["migrate"][..],
        &["plan"],
        &["apply", "--approved-plan", approved, "--operator", "clerk"],
        &["serve"],
    ] {
        let out = office.command().args(command).output().unwrap();
        assert!(!out.status.success(), "{command:?}");
        let said = [out.stdout, out.stderr].concat();
        let said = String::from_utf8_lossy(&said);
        assert!(
            said.contains("flow.deployment.history-unsupported")
                && said.contains("Start the earlier version again"),
            "{command:?}: {said}"
        );
        assert!(
            before == (contents(&db).await, std::fs::read(&audit).unwrap()),
            "{command:?} changed the ledger or the audit file"
        );
    }
}

#[tokio::test]
async fn an_open_run_of_the_retired_format_requires_the_build_that_started_it() {
    let office = Office::install();
    let (service, _log) = office.serve().await;
    let run: Admission = office
        .filing("retired-open")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    office.waiting(&run.status_link).await;
    drop(service);
    let db = connect(&office.database).await;
    db.batch_execute("UPDATE registry_flow.flow_runs SET interpreter_version='1.0.0'")
        .await
        .unwrap();
    let before = contents(&db).await;
    for command in ["plan", "serve"] {
        let out = office.command().arg(command).output().unwrap();
        assert!(!out.status.success());
        let message = [out.stdout, out.stderr].concat();
        let said = String::from_utf8_lossy(&message);
        assert!(
            said.contains("flow.deployment.history-unsupported")
                && said.contains("Finish or cancel")
                && said.contains("build that started"),
            "{said}"
        );
        assert!(before == contents(&db).await, "command changed the ledger");
    }
}

#[tokio::test]
async fn an_ended_run_of_the_retired_format_is_readable_until_payload_erasure() {
    let office = Office::install();
    let (service, _log) = office.serve().await;
    let run: Admission = office
        .filing("retired-ended")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    office.waiting(&run.status_link).await;
    drop(service);
    let db = connect(&office.database).await;
    // The earlier worker kept the step name on the run and no occurrence state.
    db.batch_execute("DELETE FROM registry_flow.flow_execution;
       UPDATE registry_flow.flow_runs SET interpreter_version='1.0.0',state='cancelled',reason='delivery-unknown',
       outcome='cancelled',output='{\"band\":\"higher\"}',last_step='fee',
       terminal_receipt=gen_random_uuid(),ended_at=now(),due_at=NULL,
       check_expected_at=NULL,wait_revision=NULL").await.unwrap();
    office.run(&["plan"]);
    let (_service, _log) = office.serve().await;
    let status: Status = office
        .client
        .get(format!("{}{}", office.port.origin(), run.status_link))
        .bearer_auth(access(&office.key, "read"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status.state, "cancelled");
    assert_eq!(status.outcome.as_deref(), Some("cancelled"));
    assert_eq!(status.last_confirmed_step.as_deref(), Some("fee"));
    assert!(status.receipt.is_some());
    db.batch_execute(
        "UPDATE registry_flow.flow_runs SET ended_at=now()-interval '2 hours',
        checked_at=now()-interval '2 hours'",
    )
    .await
    .unwrap();
    let began = Instant::now();
    loop {
        if db
            .query_one(
                "SELECT payload_erased_at IS NOT NULL AND output IS NULL AND input='{}'
           FROM registry_flow.flow_runs",
                &[],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
        {
            break;
        }
        assert!(began.elapsed() < Duration::from_secs(30));
        sleep(Duration::from_millis(100)).await;
    }
}
