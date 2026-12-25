// SPDX-License-Identifier: Apache-2.0
//! `keep: declared` over HTTP and PostgreSQL: what nobody declared reaches no
//! table, and a wait that learned nothing does not write the case again.
#![cfg(feature = "postgres-test")]

use std::{path::Path, sync::Arc, time::Duration};

use registry_coordinator::{
    adapters::HttpAdapters,
    definition::Definition,
    protocol::AdapterSet,
    runtime::{ConnectionConfig, RuntimeConfig},
    store::{RunStatus, Store},
    worker::Worker,
};
use serde_json::{json, Value};
use uuid::Uuid;
use wiremock::{
    matchers::{any, body_partial_json, query_param},
    Match, Mock, MockServer, ResponseTemplate,
};

const JOB: &str = "synthetic-job";
/// Stands in every part of a reply that nobody declared.
const CANARY: &str = "undeclared-canary";
/// The library tries a million ways for this pattern with the text [`SLOW`], and
/// then goes on to the next branch.
const SLOW_BRANCH: &str = r"{type: string, pattern: '^((a|aa)\2?)+$'}";
const SLOW: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!";

struct Harness {
    _project: tempfile::TempDir,
    definition: Definition,
    server: MockServer,
    client: tokio_postgres::Client,
    namespace: String,
    store: Arc<Store>,
    adapters: Arc<HttpAdapters>,
}

impl Harness {
    /// The project in `folder` with `keep: declared` on its operation, a `note`
    /// before the line `field` of its reply, and a connection that takes 1 MB of
    /// any JSON object.
    async fn new(folder: &Path, connection: &str, operation: &str, field: &str) -> Self {
        let project = tempfile::tempdir().unwrap();
        for file in std::fs::read_dir(folder).unwrap() {
            let file = file.unwrap();
            if file.file_type().unwrap().is_file() {
                std::fs::copy(file.path(), project.path().join(file.file_name())).unwrap();
            }
        }
        let path = project.path().join("workflow.yaml");
        let workflow = std::fs::read_to_string(&path).unwrap();
        let uses = format!("    uses: {operation}\n");
        assert_eq!(workflow.matches(&uses).count(), 1);
        assert_eq!(workflow.matches(field).count(), 1);
        let slow = [SLOW_BRANCH; 12].join(", ");
        let note = format!(
            "          note: {{type: string, maxLength: 64, anyOf: [{slow}, {{type: string}}]}}\n"
        );
        std::fs::write(
            &path,
            workflow
                .replace(&uses, &format!("{uses}    keep: declared\n"))
                .replace(field, &format!("{note}{field}")),
        )
        .unwrap();
        // An installed package can have a pattern that a new one cannot have.
        let definition = Definition::load_installed(project.path()).unwrap();
        let server = MockServer::start().await;
        let mut runtime = RuntimeConfig::load(&project.path().join("runtime.yaml")).unwrap();
        let Some(ConnectionConfig::ExternalHttp(config)) = runtime.connections.get_mut(connection)
        else {
            panic!("expected an external HTTP connection");
        };
        config.base_url = server.uri().parse().unwrap();
        config.maximum_response_bytes = 1_048_576.try_into().unwrap();
        config.response_schema = serde_json::from_value(json!({
            "type": "object", "properties": {"body": {"type": ["object", "null"]}}
        }))
        .unwrap();
        let adapters = Arc::new(HttpAdapters::new(&runtime).unwrap());
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("disposable PostgreSQL is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Arc::new(
            Store::connect(&url, &namespace)
                .await
                .unwrap()
                .with_connections(&runtime.connections),
        );
        store.migrate().await.unwrap();
        let (client, driver) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            driver.await.unwrap();
        });
        Self {
            _project: project,
            definition,
            server,
            client,
            namespace,
            store,
            adapters,
        }
    }

    async fn poll() -> Self {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples/external-job");
        let state = "          state:\n            type: string\n            enum: [queued";
        Self::new(&folder, "jobs", "external.get/v1", state).await
    }

    async fn command() -> Self {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/external-command");
        let reason = "          reason: {type: string";
        Self::new(&folder, "payments", "external.command/v1", reason).await
    }

    async fn reply(&self, status: u16, body: Value) {
        self.server.reset().await;
        self.reply_to(any(), status, body).await;
    }

    async fn reply_to(&self, request: impl Match + 'static, status: u16, body: Value) {
        Mock::given(request)
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&self.server)
            .await;
    }

    async fn job(&self, state: &str) {
        self.reply(200, whole(json!({"jobId": JOB, "state": state})))
            .await;
    }

    async fn start(&self, input: Value) -> Uuid {
        self.store
            .admit(
                &self.definition,
                input,
                "larger-replies-producer",
                &Uuid::new_v4().to_string(),
                self.adapters.binding_digest(),
            )
            .await
            .unwrap()
    }

    async fn drain(&self) {
        let worker = Worker::new(self.store.clone(), self.adapters.clone());
        for _ in 0..8 {
            if !worker.tick().await.unwrap() {
                return;
            }
        }
        panic!("bounded workflow did not quiesce");
    }

    async fn status(&self, run: Uuid) -> RunStatus {
        self.store.status(run).await.unwrap()
    }

    /// Make the next check of the wait due now.
    async fn advance(&self) {
        self.client
            .batch_execute(&format!(
                "UPDATE {0}.completion_waits SET not_before=clock_timestamp()-interval '1 second';
                 UPDATE {0}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second'
                 WHERE state='pending'",
                self.namespace
            ))
            .await
            .unwrap();
    }

    /// Whether the step of `quick` ends while two lanes are still busy with the
    /// steps of `slow`.
    async fn a_third_lane_moves(&self, slow: [Uuid; 2], quick: Uuid) -> bool {
        // The step that is due for the longest time goes first.
        for (run, minutes) in [(slow[0], 3), (slow[1], 2), (quick, 1)] {
            self.client
                .batch_execute(&format!(
                    "UPDATE {0}.completion_waits SET not_before=clock_timestamp()-interval '{minutes} minutes' WHERE run_id='{run}';
                     UPDATE {0}.jobs SET next_attempt_at=clock_timestamp()-interval '{minutes} minutes' WHERE run_id='{run}' AND state='pending'",
                    self.namespace
                ))
                .await
                .unwrap();
        }
        let lane = || {
            let worker = Worker::new(self.store.clone(), self.adapters.clone());
            tokio::spawn(async move { worker.tick().await.unwrap() })
        };
        let busy = [lane(), lane()];
        // They are at their check by then, which takes at least a second.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(lane().await.unwrap());
        let moved = busy.iter().all(|lane| !lane.is_finished());
        for lane in busy {
            assert!(lane.await.unwrap());
        }
        moved
    }

    async fn sealed_outputs(&self, run: Uuid) -> String {
        self.client
            .query_one(
                &format!(
                    "SELECT outputs::text FROM {}.runs WHERE run_id=$1",
                    self.namespace
                ),
                &[&run],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// Every row of every table of this Coordinator as text.
    async fn everything(&self) -> String {
        let tables = self
            .client
            .query(
                "SELECT tablename::text FROM pg_tables WHERE schemaname=$1",
                &[&self.namespace],
            )
            .await
            .unwrap();
        assert!(!tables.is_empty());
        let mut text = String::new();
        for table in tables {
            let table: String = table.get(0);
            let rows: Option<String> = self
                .client
                .query_one(
                    &format!(
                        "SELECT string_agg(t::text, '') FROM {}.\"{table}\" t",
                        self.namespace
                    ),
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            text.push_str(&rows.unwrap_or_default());
        }
        text
    }
}

/// `declared` with 1,000 rows of about 300 bytes that nobody declared.
fn whole(mut declared: Value) -> Value {
    declared["rows"] = (0..1_000)
        .map(|row| json!({"person": format!("{CANARY}-{row}"), "note": "x".repeat(250)}))
        .collect();
    declared[CANARY] = json!(true);
    declared
}

/// The state of the case is sealed, so the size shows that the rows are not in
/// it: they have 300 KB.
#[tokio::test]
async fn a_read_and_each_later_check_keep_only_what_is_declared() {
    let h = Harness::poll().await;
    h.job("running").await;
    let run = h.start(json!({"jobId": JOB})).await;
    h.drain().await;
    let status = h.status(run).await;
    assert_eq!(status.step, "await-terminal", "{:?}", status.failure_code);
    assert_eq!(status.state, "running", "{:?}", status.failure_code);
    assert!(h.sealed_outputs(run).await.len() < 4_096);

    h.job("succeeded").await;
    h.advance().await;
    h.drain().await;
    let status = h.status(run).await;
    assert_eq!(status.state, "finished", "{:?}", status.failure_code);
    assert_eq!(
        status.output,
        Some(json!({"state": "complete", "result": {"jobId": JOB}}))
    );
    assert!(h.sealed_outputs(run).await.len() < 4_096);
    assert!(!h.everything().await.contains(CANARY));
}

/// A waiting case is checked every 30 seconds, for days. Each new text of the
/// same state would go into the log of the database and into each backup.
#[tokio::test]
async fn a_check_that_learned_nothing_does_not_write_the_state_again() {
    let h = Harness::poll().await;
    h.job("running").await;
    let run = h.start(json!({"jobId": JOB})).await;
    h.drain().await;
    let before = h.sealed_outputs(run).await;
    for _ in 0..2 {
        h.advance().await;
        h.drain().await;
    }
    assert_eq!(h.server.received_requests().await.unwrap().len(), 3);
    assert_eq!(h.sealed_outputs(run).await, before);
    h.job("succeeded").await;
    h.advance().await;
    h.drain().await;
    assert_eq!(h.status(run).await.state, "finished");
    assert_ne!(h.sealed_outputs(run).await, before);
}

#[tokio::test]
async fn a_command_reads_only_the_declared_part_of_its_reply() {
    let h = Harness::command().await;
    h.reply(201, whole(json!({"billId": "bill-001"}))).await;
    let run = h
        .start(json!({"applicationId": "application-001", "amount": 2500}))
        .await;
    h.drain().await;
    let status = h.status(run).await;
    assert_eq!(status.state, "finished", "{:?}", status.failure_code);
    assert_eq!(status.output, Some(json!({"billId": "bill-001"})));
    // The state is sealed, so again the size shows that the rows are nowhere.
    assert!(h.sealed_outputs(run).await.len() < 4_096);
    let everything = h.everything().await;
    assert!(everything.len() < 250_000, "{} bytes", everything.len());
    assert!(!everything.contains(CANARY));
}

/// Nobody knows then whether the command had its effect.
#[tokio::test]
async fn a_command_whose_reply_is_too_large_is_in_doubt_with_the_reason() {
    let h = Harness::command().await;
    h.reply(
        201,
        json!({"billId": "bill-001", "text": "x".repeat(1_048_576)}),
    )
    .await;
    let run = h
        .start(json!({"applicationId": "application-001", "amount": 2500}))
        .await;
    h.drain().await;
    let status = h.status(run).await;
    assert_eq!(status.state, "attention");
    assert!(status.uncertain);
    assert_eq!(
        status.failure_code.as_deref(),
        Some("external-response-too-large")
    );
}

#[tokio::test]
async fn a_read_that_lacks_a_declared_field_ends_as_before() {
    let h = Harness::poll().await;
    h.reply(200, whole(json!({"jobId": JOB}))).await;
    let run = h.start(json!({"jobId": JOB})).await;
    h.drain().await;
    let status = h.status(run).await;
    assert_eq!(status.state, "attention");
    assert_eq!(
        status.failure_code.as_deref(),
        Some("completion-invalid-response")
    );
}

/// `registry-compact` gives Coordinator two threads. The author of a workflow may
/// write a pattern that gets slow with a text that is made for it, and two such
/// replies may not stop the other lanes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_slow_checks_of_a_read_stop_no_other_lane() {
    let h = Harness::poll().await;
    let mut runs = Vec::new();
    for (job, note) in [("slow-1", SLOW), ("slow-2", SLOW), ("quick", "ready")] {
        let reply = json!({"jobId": job, "state": "running", "note": note});
        h.reply_to(query_param("id", job), 200, reply).await;
        runs.push(h.start(json!({"jobId": job})).await);
    }
    let mut stopped = Vec::new();
    for check in ["the read", "the opening of the wait", "a later check"] {
        if !h.a_third_lane_moves([runs[0], runs[1]], runs[2]).await {
            stopped.push(check);
        }
    }
    assert!(stopped.is_empty(), "stopped the others: {stopped:?}");
    for run in runs {
        let status = h.status(run).await;
        assert_eq!(status.state, "running", "{:?}", status.failure_code);
        assert_eq!(status.step, "await-terminal");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_slow_checks_of_a_command_stop_no_other_lane() {
    let h = Harness::command().await;
    let mut runs = Vec::new();
    for (application, note) in [("slow-1", SLOW), ("slow-2", SLOW), ("quick", "ready")] {
        let sent = body_partial_json(json!({"reference": application}));
        h.reply_to(sent, 201, json!({"billId": application, "note": note}))
            .await;
        runs.push(
            h.start(json!({"applicationId": application, "amount": 2500}))
                .await,
        );
    }
    assert!(h.a_third_lane_moves([runs[0], runs[1]], runs[2]).await);
    h.drain().await;
    for run in runs {
        let status = h.status(run).await;
        assert_eq!(status.state, "finished", "{:?}", status.failure_code);
    }
}
