// SPDX-License-Identifier: Apache-2.0
//! The maintained external-job and document-suggestions projects over HTTP and PostgreSQL.
//! No BReg, Casework, or other Registry Stack service participates.
#![cfg(feature = "postgres-test")]

use std::sync::Arc;

use async_trait::async_trait;
use registry_coordinator::{
    adapters::HttpAdapters,
    definition::{CompletionDefinition, Definition},
    protocol::{AdapterSet, CallOutcome, CallRequest},
    runtime::{ConnectionConfig, RuntimeConfig},
    store::{Actor, Store},
    worker::Worker,
};
use serde_json::{json, Value};
use uuid::Uuid;
use wiremock::{
    matchers::{method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

const JOB: &str = "synthetic-job-private-correlation";

struct Harness {
    definition: Definition,
    server: MockServer,
    url: String,
    namespace: String,
    store: Arc<Store>,
    adapters: Arc<HttpAdapters>,
}

impl Harness {
    async fn new() -> Self {
        Self::from_project("external-job", "jobs").await
    }

    async fn from_project(project: &str, connection: &str) -> Self {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples")
            .join(project)
            .canonicalize()
            .unwrap();
        let definition = Definition::load(&source).unwrap();
        let server = MockServer::start().await;
        let mut runtime = RuntimeConfig::load(&source.join("runtime.yaml")).unwrap();
        let ConnectionConfig::ExternalHttp(config) =
            runtime.connections.get_mut(connection).unwrap()
        else {
            panic!("expected an external HTTP connection");
        };
        config.base_url = server.uri().parse().unwrap();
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
        Self {
            definition,
            server,
            url,
            namespace,
            store,
            adapters,
        }
    }

    async fn reply(&self, response: ResponseTemplate) {
        self.server.reset().await;
        Mock::given(method("GET"))
            .and(path("/jobs/status"))
            .and(query_param("id", JOB))
            .respond_with(response)
            .mount(&self.server)
            .await;
    }

    async fn state(&self, state: &str) {
        self.reply(ResponseTemplate::new(200).set_body_json(json!({"jobId":JOB,"state":state})))
            .await;
    }

    async fn start(&self) -> Uuid {
        self.store
            .admit(
                &self.definition,
                json!({"jobId":JOB}),
                "external-fixture-producer",
                &Uuid::new_v4().to_string(),
                self.adapters.binding_digest(),
            )
            .await
            .unwrap()
    }

    async fn sql(&self, sql: &str) {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        client
            .batch_execute(&sql.replace("{schema}", &self.namespace))
            .await
            .unwrap();
    }

    async fn advance(&self) {
        // Advance the synthetic database schedule, including its durable floor.
        self.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second'; UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE state='pending'").await;
    }

    async fn drain(&self, worker: &Worker) {
        for _ in 0..8 {
            if !worker.tick().await.unwrap() {
                return;
            }
        }
        panic!("bounded workflow did not quiesce");
    }

    fn worker(&self) -> Worker {
        Worker::new(self.store.clone(), self.adapters.clone())
    }

    async fn cancel(&self, run: Uuid) {
        self.store
            .cancel_owned(
                run,
                &Actor {
                    issuer: "https://issuer.example.invalid".into(),
                    subject: "operator".into(),
                    client_id: "operator-client".into(),
                    operator: true,
                },
                &registry_coordinator::reason::CoordinatorReason {
                    reason_code:
                        registry_coordinator::reason::CoordinatorReasonCode::RequestWithdrawn,
                    operator_reference: Some(
                        registry_coordinator::reason::OperatorReference::parse(
                            "synthetic-withdrawal",
                        )
                        .unwrap(),
                    ),
                },
            )
            .await
            .unwrap();
    }

    async fn begin_wait(&self) -> Uuid {
        self.state("running").await;
        let run = self.start().await;
        self.drain(&self.worker()).await;
        let inspection = self
            .store
            .inspect(run, self.adapters.binding_digest())
            .await
            .unwrap();
        assert_eq!(inspection.run.step, "await-terminal");
        assert_eq!(
            inspection.run.state, "running",
            "{:?}",
            inspection.run.failure_code
        );
        assert_eq!(inspection.waits.len(), 1);
        assert_eq!(inspection.waits[0].observations, 1);
        assert_eq!(self.server.received_requests().await.unwrap().len(), 1);
        run
    }
}

#[tokio::test]
async fn a_saved_opening_read_is_interpreted_before_any_later_reply() {
    for id in [JOB, "unrelated-job"] {
        let h = Harness::new().await;
        h.reply(ResponseTemplate::new(200).set_body_json(json!({"jobId":id, "state":"succeeded"})))
            .await;
        let run = h.start().await;
        assert!(h.worker().tick().await.unwrap());
        assert_eq!(h.server.received_requests().await.unwrap().len(), 1);
        assert_eq!(h.store.status(run).await.unwrap().step, "await-terminal");

        // A later publication cannot repair a wrong identity or change a settled result.
        h.state("failed").await;
        let restarted = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
        h.drain(&Worker::new(restarted.clone(), h.adapters.clone()))
            .await;
        assert!(h.server.received_requests().await.unwrap().is_empty());
        let inspected = restarted
            .inspect(run, h.adapters.binding_digest())
            .await
            .unwrap();
        if id == JOB {
            assert_eq!(inspected.run.state, "finished");
            assert_eq!(
                inspected.run.output,
                Some(json!({"state":"complete","result":{"jobId":JOB}}))
            );
            assert!(inspected.waits.is_empty());
        } else {
            assert_eq!(inspected.run.state, "attention");
            assert_eq!(inspected.waits[0].observations, 1);
            assert!(inspected.run.output.is_none());
        }
    }
}

#[tokio::test]
async fn frozen_external_read_survives_restart_and_inspects_its_bounded_wait() {
    let h = Harness::new().await;
    let run = h.begin_wait().await;
    let before = h
        .store
        .inspect(run, h.adapters.binding_digest())
        .await
        .unwrap();
    let wait = &before.waits[0];
    assert_eq!(wait.accepted_step, "read");
    assert_eq!(wait.completion, "terminal");
    assert_eq!(wait.minimum_interval_seconds, 30);
    assert_eq!(wait.observation_limit, 21);
    assert!(
        before.effects.is_empty(),
        "GET acceptance is not a mutation effect"
    );
    assert!(!serde_json::to_string(&before).unwrap().contains(JOB));

    h.state("succeeded").await;
    let restarted = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
    let worker = Worker::new(restarted.clone(), h.adapters.clone());
    // Restart and unmatched signals cannot accelerate the persisted read floor.
    for _ in 0..10 {
        restarted.wake("jobs", Uuid::new_v4()).await.unwrap();
    }
    assert!(!worker.tick().await.unwrap());
    assert!(h.server.received_requests().await.unwrap().is_empty());
    h.advance().await;
    h.drain(&worker).await;
    let after = restarted
        .inspect(run, h.adapters.binding_digest())
        .await
        .unwrap();
    assert_eq!(after.run.state, "finished");
    assert_eq!(after.run.outcome.as_deref(), Some("job-result"));
    assert_eq!(
        after.run.output,
        Some(json!({"state":"complete","result":{"jobId":JOB}}))
    );
    assert!(after.waits.is_empty());
    let requests = h.server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].url.query_pairs().collect::<Vec<_>>(),
        [("id".into(), JOB.into())]
    );
}

#[tokio::test]
async fn external_terminal_refusal_is_a_typed_result_and_never_an_unknown_command() {
    let h = Harness::new().await;
    let run = h.begin_wait().await;
    h.state("failed").await;
    h.advance().await;
    h.drain(&h.worker()).await;
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "finished");
    assert!(!status.uncertain);
    assert_eq!(
        status.output,
        Some(json!({"state":"refused","code":"external-job-failed"}))
    );
}

#[tokio::test]
async fn wrong_correlation_malformed_oversized_and_redirected_reads_cannot_advance() {
    for response in [
        ResponseTemplate::new(200)
            .set_body_json(json!({"jobId":"another-private-job","state":"succeeded"})),
        ResponseTemplate::new(200).set_body_string("malformed-private-canary"),
        ResponseTemplate::new(200)
            .set_body_json(json!({"jobId":JOB,"state":"surprising-private-canary"})),
        ResponseTemplate::new(200).set_body_string("x".repeat(2 * 1024 * 1024)),
        ResponseTemplate::new(302)
            .insert_header("location", "http://127.0.0.1:9/private-redirect-canary"),
    ] {
        let h = Harness::new().await;
        let run = h.begin_wait().await;
        h.reply(response).await;
        h.advance().await;
        h.drain(&h.worker()).await;
        let inspection = h
            .store
            .inspect(run, h.adapters.binding_digest())
            .await
            .unwrap();
        assert_eq!(inspection.run.state, "attention");
        assert_eq!(inspection.run.step, "await-terminal");
        assert!(
            !inspection.run.uncertain,
            "inability to read is not dispatch ambiguity"
        );
        assert!(inspection.run.output.is_none());
        assert_eq!(inspection.waits[0].observations, 2);
        assert!(
            inspection.recovery.retry_allowed,
            "read-only recovery keeps its original correlation"
        );
        let text = serde_json::to_string(&inspection).unwrap();
        for private in [
            JOB,
            "another-private-job",
            "malformed-private-canary",
            "surprising-private-canary",
            "private-redirect-canary",
        ] {
            assert!(!text.contains(private));
        }
        assert_eq!(h.server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn outage_honors_retry_after_and_observation_budget_survives_retry() {
    let h = Harness::new().await;
    let run = h.begin_wait().await;
    h.reply(ResponseTemplate::new(503).insert_header("retry-after", "120"))
        .await;
    h.advance().await;
    h.drain(&h.worker()).await;
    let inspection = h
        .store
        .inspect(run, h.adapters.binding_digest())
        .await
        .unwrap();
    assert_eq!(inspection.run.state, "running");
    assert_eq!(inspection.waits[0].observations, 2);
    let spacing = inspection.waits[0].not_before - chrono::Utc::now();
    assert!(
        spacing.num_seconds() >= 115,
        "Retry-After is a durable floor"
    );
    h.sql("UPDATE {schema}.completion_waits SET observations=21")
        .await;
    h.advance().await;
    h.drain(&h.worker()).await;
    let exhausted = h
        .store
        .inspect(run, h.adapters.binding_digest())
        .await
        .unwrap();
    assert_eq!(exhausted.run.state, "attention");
    assert_eq!(
        exhausted.run.failure_code.as_deref(),
        Some("observation-budget-exhausted")
    );
    assert_eq!(h.server.received_requests().await.unwrap().len(), 1);
    h.store
        .retry_same(run, h.adapters.binding_digest())
        .await
        .unwrap();
    h.drain(&h.worker()).await;
    assert_eq!(
        h.store
            .inspect(run, h.adapters.binding_digest())
            .await
            .unwrap()
            .waits[0]
            .observations,
        21
    );
    assert_eq!(
        h.server.received_requests().await.unwrap().len(),
        1,
        "retry cannot reset a spent budget"
    );
}

#[tokio::test]
async fn a_pending_read_crossing_the_cutoff_schedules_the_final_read_at_its_reserved_floor() {
    struct CrossingRead(Arc<Harness>);

    #[async_trait]
    impl AdapterSet for CrossingRead {
        fn binding_digest(&self) -> &str {
            self.0.adapters.binding_digest()
        }

        fn observation_interval(&self, _: &str, _: &CompletionDefinition) -> u32 {
            180
        }

        fn minimum_observation_interval(&self, _: &str, _: &CompletionDefinition) -> u32 {
            90
        }

        async fn call(&self, request: &CallRequest) -> CallOutcome {
            // Move the cutoff inside the reserved read, before the reply arrives.
            self.0
                .sql(
                    "UPDATE {schema}.completion_waits SET timeout_at=transaction_timestamp(),
                     started_at=transaction_timestamp()-interval '600 seconds'
                     WHERE read_at<transaction_timestamp() AND timeout_at>transaction_timestamp()
                     AND not_before=read_at+interval '90 seconds'",
                )
                .await;
            self.0.adapters.call(request).await
        }
    }

    let mut h = Harness::new().await;
    let mut snapshot: Value = serde_json::from_str(&h.definition.snapshot().unwrap()).unwrap();
    snapshot["workflow"]["observationChecks"] = json!({"read":[]});
    h.definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();
    let h = Arc::new(h);
    let run = h.begin_wait().await;
    h.advance().await;
    let worker = Worker::new(h.store.clone(), Arc::new(CrossingRead(h.clone())));
    assert!(worker.tick().await.unwrap());
    let inspection = h
        .store
        .inspect(run, h.adapters.binding_digest())
        .await
        .unwrap();
    let wait = &inspection.waits[0];
    assert_eq!(wait.observations, 2);
    assert_eq!(wait.minimum_interval_seconds, 90);
    assert!(wait.timeout_at < wait.not_before);
    assert_eq!(wait.next_observation_at, Some(wait.not_before));
    assert!(!worker.tick().await.unwrap());

    h.state("succeeded").await;
    h.advance().await;
    h.drain(&h.worker()).await;
    assert_eq!(
        h.store.status(run).await.unwrap().outcome.as_deref(),
        Some("job-result")
    );
    assert_eq!(h.server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn final_observation_waits_for_the_floor_and_a_failed_read_proves_nothing() {
    for (state, outcome) in [("succeeded", "job-result"), ("running", "job-wait-expired")] {
        let mut h = Harness::new().await;
        // An unpinned report requires a final read and uses the job's own
        // correlation check. Only a pinned report has private selectors.
        let mut snapshot: Value = serde_json::from_str(&h.definition.snapshot().unwrap()).unwrap();
        snapshot["workflow"]["observationChecks"] = json!({"read":[]});
        h.definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();
        let run = h.begin_wait().await;
        h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second',started_at=clock_timestamp()-interval '601 seconds'; UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
        h.reply(ResponseTemplate::new(503).insert_header("retry-after", "60"))
            .await;
        h.drain(&h.worker()).await;
        assert!(h.server.received_requests().await.unwrap().is_empty());
        h.advance().await;
        h.drain(&h.worker()).await;
        let before = h
            .store
            .inspect(run, h.adapters.binding_digest())
            .await
            .unwrap();
        assert_eq!(before.run.state, "running");
        assert_eq!(before.waits[0].observations, 2);
        let wait = &before.waits[0];
        assert_eq!(wait.next_observation_at, Some(wait.not_before));
        // Compare the two durable instants, independent of test execution time.
        h.sql(
            "DO $$ BEGIN IF NOT EXISTS (
            SELECT 1 FROM {schema}.completion_waits
            WHERE not_before >= read_at + interval '60 seconds'
        ) THEN RAISE EXCEPTION 'Retry-After was shortened'; END IF; END $$",
        )
        .await;
        h.state(state).await;
        h.advance().await;
        let restarted = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
        h.drain(&Worker::new(restarted.clone(), h.adapters.clone()))
            .await;
        assert_eq!(
            restarted.status(run).await.unwrap().outcome.as_deref(),
            Some(outcome)
        );
        assert_eq!(h.server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn an_unavailable_final_read_cannot_assign_a_pending_document_to_intake() {
    let h = Harness::from_project("document-suggestions", "documents").await;
    h.state("pending").await;
    Mock::given(method("POST"))
        .and(path("/jobs"))
        .and(wiremock::matchers::body_json(json!({"jobId": JOB})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"jobId": JOB})))
        .expect(1)
        .mount(&h.server)
        .await;
    let run = h.start().await;
    h.drain(&h.worker()).await;
    let binding = h.adapters.binding_digest();
    let opening = h.store.inspect(run, binding).await.unwrap();
    assert_eq!(opening.run.step, "await-job");
    assert_eq!(opening.waits[0].observations, 1);
    assert_eq!(opening.waits[0].minimum_interval_seconds, 300);
    h.server.verify().await;
    h.sql(
        "DO $$ BEGIN IF NOT EXISTS (
        SELECT 1 FROM {schema}.completion_waits
        WHERE timeout_at = started_at + interval '2 hours'
    ) THEN RAISE EXCEPTION 'wrong document wait'; END IF; END $$;
    UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second',
        started_at=clock_timestamp()-interval '7201 seconds'",
    )
    .await;

    h.reply(ResponseTemplate::new(503).insert_header("retry-after", "60"))
        .await;
    h.advance().await;
    h.drain(&h.worker()).await;
    let unavailable = h.store.inspect(run, binding).await.unwrap();
    assert_eq!(unavailable.waits[0].observations, 2);
    assert_eq!(unavailable.run.state, "running");
    assert!(unavailable.run.outcome.is_none());
    assert!(unavailable.follow_up.is_none());
    assert_eq!(h.server.received_requests().await.unwrap().len(), 1);

    // Only a new answer for this job can establish that it is still pending.
    h.state("pending").await;
    h.advance().await;
    let restored = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
    h.drain(&Worker::new(restored.clone(), h.adapters.clone()))
        .await;
    let pending = restored.inspect(run, binding).await.unwrap();
    assert_eq!(pending.run.outcome.as_deref(), Some("outstanding"));
    assert_eq!(pending.follow_up.unwrap().office, "intake");
    assert_eq!(h.server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_pending_opener_at_the_service_cutoff_does_not_need_an_impossible_extra_read() {
    for (initial, outcome) in [("running", "job-wait-expired"), ("succeeded", "job-result")] {
        let mut h = Harness::new().await;
        let mut snapshot: Value = serde_json::from_str(&h.definition.snapshot().unwrap()).unwrap();
        snapshot["workflow"]["observationChecks"] = json!({"read":[]});
        snapshot["workflow"]["serviceDeadline"] = json!({"seconds":30,"next":"deadline"});
        snapshot["workflow"]["steps"]["deadline"] =
            snapshot["workflow"]["steps"]["stopped-waiting"].clone();
        h.definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();
        h.state(initial).await;
        let run = h.start().await;
        h.sql("UPDATE {schema}.runs SET service_deadline_at=clock_timestamp()")
            .await;
        h.drain(&h.worker()).await;
        let result = h.store.status(run).await.unwrap();
        assert_eq!(
            result.outcome.as_deref(),
            Some(outcome),
            "{initial} at the service cutoff"
        );
        assert_eq!(
            result.step,
            if initial == "running" {
                "deadline"
            } else {
                "report-terminal"
            }
        );
        assert_eq!(h.server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn losing_the_wait_lease_cannot_lose_an_accepted_terminal_reply() {
    let h = Harness::new().await;
    h.state("succeeded").await;
    let run = h.start().await;
    assert!(h.worker().tick().await.unwrap());
    assert_eq!(h.store.status(run).await.unwrap().step, "await-terminal");
    h.sql("UPDATE {schema}.jobs SET state='leased',attempt=1,next_attempt_at=NULL,attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second',lease_token=gen_random_uuid() WHERE state='pending' AND step='await-terminal'").await;
    h.state("failed").await;
    let worker = h.worker();
    worker.tick().await.unwrap();
    let waiting = h.store.status(run).await.unwrap();
    assert_eq!(waiting.failure_code.as_deref(), Some("lease-lapsed"));
    assert_eq!(waiting.state, "running");
    h.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'")
        .await;
    h.drain(&worker).await;
    assert_eq!(
        h.store.status(run).await.unwrap().output,
        Some(json!({"state":"complete","result":{"jobId":JOB}}))
    );
    assert!(h.server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn an_ordinary_timeout_does_not_start_an_overdue_provider_read() {
    let h = Harness::new().await;
    let run = h.begin_wait().await;
    h.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '601 seconds',timeout_at=clock_timestamp()-interval '1 second'").await;
    h.advance().await;
    h.state("succeeded").await;
    h.drain(&h.worker()).await;
    assert!(h.server.received_requests().await.unwrap().is_empty());
    assert_eq!(
        h.store.status(run).await.unwrap().outcome.as_deref(),
        Some("job-wait-expired")
    );
}

#[tokio::test]
async fn timeout_cancellation_and_deadline_stop_polling_without_claiming_job_failure() {
    for (stop, lapsed) in [
        ("cancel", false),
        ("cancel", true),
        ("deadline", false),
        ("deadline", true),
    ] {
        let h = Harness::new().await;
        let run = h.begin_wait().await;
        h.state("succeeded").await;
        if lapsed {
            h.sql("UPDATE {schema}.jobs SET state='leased',attempt=1,next_attempt_at=NULL,attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second',lease_token=gen_random_uuid() WHERE state='pending'").await;
        }
        match stop {
            "deadline" => {
                h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
                    .await
            }
            _ => h.cancel(run).await,
        }
        h.drain(&h.worker()).await;
        let status = h
            .store
            .inspect(run, h.adapters.binding_digest())
            .await
            .unwrap();
        assert!(status.waits.is_empty());
        match stop {
            "deadline" => assert_eq!(status.run.state, "expired", "lapsed: {lapsed}"),
            _ => assert_eq!(status.run.state, "cancelled", "lapsed: {lapsed}"),
        }
        assert!(
            h.server.received_requests().await.unwrap().is_empty(),
            "stopping a wait is not a final job read"
        );
    }
}

/// An outside service is not read after the end of its wait, so a lapsed poll
/// takes its route at that end and does not wait for its next read.
#[tokio::test]
async fn a_lapsed_poll_ends_with_its_wait_and_reads_nothing_more() {
    let h = Harness::new().await;
    let run = h.begin_wait().await;
    h.sql("UPDATE {schema}.jobs SET state='leased',attempt=1,next_attempt_at=NULL,attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second',lease_token=gen_random_uuid() WHERE state='pending'; UPDATE {schema}.completion_waits SET not_before=clock_timestamp()+interval '1 hour',timeout_at=clock_timestamp()+interval '20 seconds'").await;
    h.state("succeeded").await;
    h.drain(&h.worker()).await;
    let waiting = h.store.status(run).await.unwrap();
    assert_eq!(waiting.state, "running");
    let pause = waiting.next_due_at.unwrap() - chrono::Utc::now();
    assert!(
        (10..=21).contains(&pause.num_seconds()),
        "the end of the wait: {pause}"
    );
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second'; UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    h.drain(&h.worker()).await;
    let ended = h.store.status(run).await.unwrap();
    assert_eq!(ended.outcome.as_deref(), Some("job-wait-expired"));
    assert!(h.server.received_requests().await.unwrap().is_empty());
}

/// A person cancels a wait that ten lapses in a row left to them.
#[tokio::test]
async fn a_poll_held_after_its_tenth_lapse_can_be_cancelled() {
    let h = Harness::new().await;
    let run = h.begin_wait().await;
    h.sql("UPDATE {schema}.jobs SET state='leased',attempt=10,next_attempt_at=NULL,attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second',lease_token=gen_random_uuid() WHERE state='pending'").await;
    h.drain(&h.worker()).await;
    assert_eq!(h.store.status(run).await.unwrap().state, "attention");
    h.cancel(run).await;
    h.drain(&h.worker()).await;
    let status = h
        .store
        .inspect(run, h.adapters.binding_digest())
        .await
        .unwrap();
    assert_eq!(status.run.state, "cancelled");
    assert!(status.waits.is_empty());
}

// The connection admits a status without `state` and the operation does not.
#[tokio::test]
async fn an_opening_read_the_operation_cannot_accept_is_held_and_read_again() {
    let h = Harness::from_project("document-suggestions", "documents").await;
    h.reply(ResponseTemplate::new(200).set_body_json(json!({"jobId":JOB})))
        .await;
    Mock::given(method("POST"))
        .and(path("/jobs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"jobId": JOB})))
        .mount(&h.server)
        .await;
    let run = h.start().await;
    h.drain(&h.worker()).await;
    let binding = h.adapters.binding_digest();
    let methods = || async {
        h.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| request.method.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(methods().await, ["POST", "GET"]);

    // The same answer again keeps the run held, and only the read is repeated.
    for reads in [0, 1] {
        if reads == 1 {
            h.reply(ResponseTemplate::new(200).set_body_json(json!({"jobId":JOB})))
                .await;
            h.store.retry_same(run, binding).await.unwrap();
            h.drain(&h.worker()).await;
            assert_eq!(methods().await, ["GET"]);
        }
        let held = h.store.inspect(run, binding).await.unwrap().run;
        assert_eq!(held.state, "attention");
        assert_eq!(held.step, "read");
        assert_eq!(
            held.failure_code.as_deref(),
            Some("completion-invalid-response")
        );
        assert!(held.outcome.is_none());
    }

    h.state("pending").await;
    h.store.retry_same(run, binding).await.unwrap();
    h.drain(&h.worker()).await;
    assert_eq!(methods().await, ["GET"]);
    let waiting = h.store.inspect(run, binding).await.unwrap();
    assert_eq!(waiting.run.step, "await-job");
    assert_eq!(waiting.run.state, "running");
    assert_eq!(waiting.waits[0].observations, 1);
}
