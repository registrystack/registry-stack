// SPDX-License-Identifier: Apache-2.0
//! Canonical standalone review through the maintained HTTP client and real
//! Coordinator PostgreSQL. The substitute is source neutral and needs no BReg.
#![cfg(feature = "postgres-test")]
#[path = "support/database_clock.rs"]
mod database_clock;
mod support;

use registry_casework_client::{submission_digest, ReviewCreateRequest};
use registry_coordinator::{
    adapters::{ConnectionConfig, HttpAdapters, RuntimeConfig},
    definition::Definition,
    protocol::AdapterSet,
    store::{Actor, Store},
    worker::Worker,
};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;
use wiremock::{
    matchers::{body_json, header, method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

const REQUEST: &str = "00000000-0000-4000-8000-0000000000a1";
const RESULT: &str = "00000000-0000-4000-8000-0000000000a2";
const PRIVATE: &str = "submitted-notice-private-canary";

fn input() -> Value {
    json!({"policy":{"id":"notice-review","version":"1","digest":format!("sha256:{}","b".repeat(64))},
        "subject":{"source":"notices","type":"notice","id":"notice-7","version":"3","digest":format!("sha256:{}","a".repeat(64))},
        "requesterReference":"notice-request-7","context":{"mode":"submitted","snapshot":{"summary":PRIVATE}}})
}
fn accepted() -> Value {
    let input: ReviewCreateRequest = serde_json::from_value(input()).unwrap();
    json!({"requestId":REQUEST,"subject":input.subject,"policy":input.policy,
        "submissionDigest":submission_digest("coordinator","notices",&input).unwrap()})
}
fn result(status: &str) -> Value {
    let accepted = accepted();
    let mut result = json!({"requestId":REQUEST,"resultId":RESULT,"subject":accepted["subject"],"policy":accepted["policy"],"submissionDigest":accepted["submissionDigest"],
        "status":status,"completedAt":"2026-10-14T00:00:00Z","availableUntil":"2026-11-14T00:00:00Z"});
    match status {
        "approved" => result["outcome"] = json!("approved"),
        "rejected" => result["outcome"] = json!("notice-not-approved"),
        _ => {}
    }
    result
}
fn answer(status: u16, value: Value) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("traceparent", support::TRACE)
        .set_body_json(value)
}
struct Harness {
    _root: tempfile::TempDir,
    _token: MockServer,
    casework: MockServer,
    definition: Definition,
    runtime: RuntimeConfig,
    adapters: Arc<HttpAdapters>,
    store: Arc<Store>,
    url: String,
    namespace: String,
}
impl Harness {
    async fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples/standalone-review");
        for file in ["workflow.yaml", "procedure.bpmn"] {
            std::fs::copy(project.join(file), root.path().join(file)).unwrap();
        }
        let definition = Definition::load(root.path()).unwrap();
        let token = MockServer::start().await;
        let casework = MockServer::start().await;
        let issuer = support::issuer().await;
        let mut config = support::config(root.path(), &issuer, &casework.uri(), &casework.uri());
        let mut authorization = config.connections["applications"]
            .authorization()
            .unwrap()
            .clone();
        authorization.token_endpoint = format!("{}/token", token.uri()).parse().unwrap();
        authorization.resource = "urn:example:casework".into();
        authorization.scopes = vec!["casework:review".into()];
        config.connections.clear();
        config.connections.insert(
            "review".into(),
            ConnectionConfig::CaseworkReviewProducer(
                registry_coordinator::runtime::CaseworkConnectionConfig {
                    maximum_concurrent_calls: None,
                    base_url: casework.uri().parse().unwrap(),
                    authorization,
                    profile: "coordinator-producer".into(),
                    producer: "coordinator".into(),
                    completion: None,
                    result_check_seconds: None,
                    request_link: None,
                },
            ),
        );
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"access_token":"fixture-token","token_type":"Bearer","expires_in":40,
            "issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}),
            ))
            .mount(&token)
            .await;
        let adapters = Arc::new(HttpAdapters::new(&config).unwrap());
        issuer.stop().await;
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("disposable PostgreSQL is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
        store.migrate().await.unwrap();
        Self {
            _root: root,
            _token: token,
            casework,
            definition,
            runtime: config,
            adapters,
            store,
            url,
            namespace,
        }
    }
    fn binding(&self) -> String {
        self.adapters.binding_digest_for(&self.definition.workflow)
    }
    fn worker(&self) -> Worker {
        Worker::new(self.store.clone(), self.adapters.clone())
    }
    async fn submit_response(&self, value: Value) {
        Mock::given(method("POST"))
            .and(path("/v1/review-requests"))
            .and(query_param("accessProfile", "coordinator-producer"))
            .and(header("authorization", "Bearer fixture-token"))
            .and(body_json(input()))
            .respond_with(answer(201, value))
            .expect(1)
            .mount(&self.casework)
            .await;
    }
    async fn observation(&self, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path(format!("/v1/review-requests/{REQUEST}/result")))
            .and(query_param("accessProfile", "coordinator-producer"))
            .and(header("authorization", "Bearer fixture-token"))
            .respond_with(response)
            .mount(&self.casework)
            .await;
    }
    async fn start(&self) -> Uuid {
        self.store
            .admit(
                &self.definition,
                input(),
                "notice-producer",
                &Uuid::new_v4().to_string(),
                &self.binding(),
            )
            .await
            .unwrap()
    }
    async fn client(&self) -> tokio_postgres::Client {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        client
    }
    async fn sql(&self, sql: &str) {
        self.client()
            .await
            .batch_execute(&sql.replace("{schema}", &self.namespace))
            .await
            .unwrap();
    }
    // Move the whole observation window so the final read is due and the
    // existing opening read still fits the original fourteen-day budget.
    async fn elapse_review_period(&self) {
        self.sql("UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '14 days 1 hour',timeout_at=clock_timestamp()-interval '1 hour',not_before=clock_timestamp()-interval '1 hour'; UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    }
    async fn drain(&self, worker: &Worker) {
        for _ in 0..8 {
            if !worker.tick().await.unwrap() {
                return;
            }
        }
        panic!("workflow did not quiesce");
    }
}

#[tokio::test]
async fn exact_standalone_results_survive_restart_without_breg_or_source_reads() {
    for status in ["approved", "rejected", "superseded"] {
        let h = Harness::new().await;
        h.submit_response(accepted()).await;
        h.observation(ResponseTemplate::new(202).insert_header("traceparent", support::TRACE))
            .await;
        let run = h.start().await;
        h.drain(&h.worker()).await;
        let inspection = h.store.inspect(run, &h.binding()).await.unwrap();
        assert_eq!(inspection.run.step, "await-result");
        assert_eq!(inspection.waits.len(), 1);
        assert_eq!(inspection.effects.len(), 1);
        assert_eq!(
            serde_json::to_value(&inspection.effects[0]).unwrap()["state"],
            "accepted"
        );
        assert!(!serde_json::to_string(&inspection)
            .unwrap()
            .contains(PRIVATE));
        h.casework.verify().await;
        h.casework.reset().await;
        h.observation(answer(200, result(status))).await;
        h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second'; UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
        let restarted = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
        h.drain(&Worker::new(restarted.clone(), h.adapters.clone()))
            .await;
        let finished = restarted.status(run).await.unwrap();
        assert_eq!(finished.state, "finished");
        assert_eq!(finished.outcome.as_deref(), Some("review-result"));
        assert_eq!(finished.output, Some(result(status)));
        assert_eq!(
            h.casework.received_requests().await.unwrap().len(),
            1,
            "only the exact retained result is read"
        );
    }
}

fn operator() -> Actor {
    Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: "operator".into(),
        client_id: "operator".into(),
        operator: true,
    }
}

#[tokio::test]
async fn an_active_review_request_link_is_only_in_inspection_with_the_matching_runtime() {
    let h = Harness::new().await;
    h.submit_response(accepted()).await;
    h.observation(ResponseTemplate::new(202).insert_header("traceparent", support::TRACE))
        .await;
    let run = h.start().await;
    h.drain(&h.worker()).await;
    let operator = operator();

    let without_link = h
        .store
        .inspect_runtime_owned(run, &h.runtime, &operator)
        .await
        .unwrap();
    assert_eq!(without_link.waits.len(), 1);
    assert!(without_link.waits[0].request_link.is_none());

    let mut document = h.runtime.document().unwrap();
    document["connections"]["review"]["requestLink"] =
        json!("https://staff.example.test/casework/tasks#requestId={requestId}");
    let path = h._root.path().canonicalize().unwrap().join("runtime.yaml");
    support::private_file(&path, document.to_string().as_bytes());
    let runtime = RuntimeConfig::load(&path).unwrap();
    let waiting = h
        .store
        .inspect_runtime_owned(run, &runtime, &operator)
        .await
        .unwrap();
    assert_eq!(waiting.waits.len(), 1);
    assert!(!waiting.recovery.retry_allowed);
    let response = serde_json::to_value(&waiting).unwrap();
    assert_eq!(
        response["waits"][0]["requestLink"],
        format!("https://staff.example.test/casework/tasks#requestId={REQUEST}")
    );
    assert!(!response.to_string().contains(PRIVATE));
    assert_eq!(
        waiting.waits[0].observations,
        without_link.waits[0].observations
    );
    assert!(h.store.inspect(run, &h.binding()).await.unwrap().waits[0]
        .request_link
        .is_none());

    let outsider = Actor {
        operator: false,
        ..operator.clone()
    };
    assert_eq!(
        h.store
            .inspect_runtime_owned(run, &runtime, &outsider)
            .await
            .unwrap_err()
            .code,
        "run-absent"
    );
    let status = h.store.status_owned(run, &operator).await.unwrap();
    let list = h
        .store
        .list_owned(10, &operator, std::slice::from_ref(&status.workflow))
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    for ordinary in [
        serde_json::to_string(&status).unwrap(),
        serde_json::to_string(&list).unwrap(),
    ] {
        assert!(!ordinary.contains(REQUEST));
        assert!(!ordinary.contains("requestLink"));
    }

    document["connections"]["review"]["producer"] = json!("other-producer");
    support::private_file(&path, document.to_string().as_bytes());
    let changed = RuntimeConfig::load(&path).unwrap();
    let rebound = h
        .store
        .inspect_runtime_owned(run, &changed, &operator)
        .await
        .unwrap();
    assert_eq!(rebound.waits.len(), 1);
    assert!(rebound.waits[0].request_link.is_none());
    assert_eq!(h.casework.received_requests().await.unwrap().len(), 2);

    h.casework.reset().await;
    h.observation(answer(200, result("approved"))).await;
    h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second'; UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    h.drain(&h.worker()).await;
    let finished = h
        .store
        .inspect_runtime_owned(run, &runtime, &operator)
        .await
        .unwrap();
    assert_eq!(finished.run.state, "finished");
    assert!(finished.waits.is_empty());
    let cutoff = database_clock::retention_cutoff(&h.client().await).await;
    assert_eq!(
        h.store
            .retain_terminal(cutoff, 100, &operator)
            .await
            .unwrap(),
        1
    );
    let erased = h
        .store
        .inspect_runtime_owned(run, &runtime, &operator)
        .await
        .unwrap();
    assert!(erased.waits.is_empty());
    assert!(!serde_json::to_string(&erased).unwrap().contains(REQUEST));
}

#[tokio::test]
async fn a_held_review_retains_its_wait_but_loses_its_request_link_at_the_run_deadline() {
    let h = Harness::new().await;
    h.submit_response(accepted()).await;
    h.observation(
        ResponseTemplate::new(503)
            .insert_header("traceparent", support::TRACE)
            .insert_header("retry-after", "invalid"),
    )
    .await;
    let run = h.start().await;
    h.drain(&h.worker()).await;
    let mut document = h.runtime.document().unwrap();
    document["connections"]["review"]["requestLink"] =
        json!("https://staff.example.test/review%20tasks/{requestId}");
    let path = h._root.path().canonicalize().unwrap().join("runtime.yaml");
    support::private_file(&path, document.to_string().as_bytes());
    let runtime = RuntimeConfig::load(&path).unwrap();
    let operator = operator();
    let held = h
        .store
        .inspect_runtime_owned(run, &runtime, &operator)
        .await
        .unwrap();
    assert_eq!(held.run.state, "attention");
    assert!(held.recovery.retry_allowed);
    assert_eq!(held.waits.len(), 1);
    assert_eq!(
        held.waits[0].request_link,
        Some(format!(
            "https://staff.example.test/review%20tasks/{REQUEST}"
        ))
    );

    // Only the run deadline passes. No worker, retry or cancellation ends the wait.
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    let late = h
        .store
        .inspect_runtime_owned(run, &runtime, &operator)
        .await
        .unwrap();
    assert_eq!(late.run.state, "attention");
    assert_eq!(late.waits.len(), 1);
    assert_eq!(late.waits[0].step, held.waits[0].step);
    assert_eq!(late.waits[0].observations, held.waits[0].observations);
    let response = serde_json::to_value(&late).unwrap();
    assert_eq!(response["recovery"]["retryAllowed"], false);
    assert_eq!(response["recovery"]["reason"], "deadline-reached");
    assert!(response["waits"][0].get("requestLink").is_none());
    assert!(!response.to_string().contains(REQUEST));
}

#[tokio::test]
async fn runtime_inspection_refuses_unreadable_retained_review_outputs() {
    let h = Harness::new().await;
    h.submit_response(accepted()).await;
    h.observation(ResponseTemplate::new(202).insert_header("traceparent", support::TRACE))
        .await;
    let run = h.start().await;
    h.drain(&h.worker()).await;
    h.sql("UPDATE {schema}.runs SET outputs='{}'::jsonb").await;
    let error = h
        .store
        .inspect_runtime_owned(run, &h.runtime, &operator())
        .await
        .unwrap_err();
    assert_eq!(error.code, "protected-state-unavailable");
}

#[tokio::test]
async fn changed_policy_or_submission_acceptance_cannot_create_an_observation_wait() {
    for field in ["version", "digest", "submissionDigest"] {
        let h = Harness::new().await;
        let mut wrong = accepted();
        if field == "submissionDigest" {
            wrong[field] = json!(format!("sha256:{}", "e".repeat(64)));
        } else {
            wrong["policy"][field] = if field == "version" {
                json!("2")
            } else {
                json!(format!("sha256:{}", "d".repeat(64)))
            };
        }
        h.submit_response(wrong).await;
        h.observation(answer(200, result("approved"))).await;
        let run = h.start().await;
        h.drain(&h.worker()).await;
        let inspection = h.store.inspect(run, &h.binding()).await.unwrap();
        assert_eq!(inspection.run.state, "attention");
        assert!(inspection.run.uncertain);
        assert!(inspection.waits.is_empty());
        assert_eq!(
            serde_json::to_value(&inspection.effects[0]).unwrap()["state"],
            "unknown"
        );
        assert!(h
            .casework
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method == "POST"));
    }
}

#[tokio::test]
async fn withdrawal_reports_already_terminal_races_under_its_own_current_authority() {
    for (stop, outcome, status) in [
        ("timeout", "cancelled", "cancelled"),
        ("cancel", "cancelled", "cancelled"),
        ("timeout", "already-terminal", "approved"),
        ("cancel", "already-terminal", "rejected"),
    ] {
        let h = Harness::new().await;
        h.submit_response(accepted()).await;
        h.observation(ResponseTemplate::new(202).insert_header("traceparent", support::TRACE))
            .await;
        let cancellation = json!({"outcome":outcome,"result":result(status)});
        Mock::given(method("POST"))
            .and(path(format!("/v1/review-requests/{REQUEST}/cancel")))
            .and(query_param("accessProfile", "coordinator-producer"))
            .and(header("authorization", "Bearer fixture-token"))
            .respond_with(answer(200, cancellation.clone()))
            .expect(1)
            .mount(&h.casework)
            .await;
        let run = h.start().await;
        h.drain(&h.worker()).await;
        if stop == "timeout" {
            h.elapse_review_period().await;
        } else {
            h.store
                .cancel_owned(
                    run,
                    &Actor {
                        issuer: "https://issuer.example.invalid".into(),
                        subject: "operator".into(),
                        client_id: "operator".into(),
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
        h.drain(&h.worker()).await;
        let finished = h.store.status(run).await.unwrap();
        assert_eq!(finished.state, "finished");
        assert_eq!(
            finished.outcome.as_deref(),
            Some(if stop == "timeout" {
                "timeout-withdrawal-result"
            } else {
                "operator-withdrawal-result"
            })
        );
        assert_eq!(finished.output, Some(cancellation));
        let requests = h.casework.received_requests().await.unwrap();
        assert_eq!(
            requests.iter().filter(|r| r.method == "GET").count(),
            if stop == "timeout" { 2 } else { 1 }
        );
        assert!(requests
            .iter()
            .all(|r| r.url.path().starts_with("/v1/review-requests")));
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.url.path().ends_with("/cancel"))
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn a_late_read_counts_only_a_decision_recorded_by_the_limit() {
    for (offset, on_time) in [(-1, true), (0, true), (1, false)] {
        let h = Harness::new().await;
        h.submit_response(accepted()).await;
        h.observation(ResponseTemplate::new(202).insert_header("traceparent", support::TRACE))
            .await;
        let run = h.start().await;
        h.drain(&h.worker()).await;
        // The limit passed an hour ago and no worker has read the result since.
        h.elapse_review_period().await;
        let limit = h.store.inspect(run, &h.binding()).await.unwrap().waits[0].timeout_at;
        let mut decision = result("approved");
        decision["completedAt"] = json!(limit + chrono::Duration::microseconds(offset));
        decision["availableUntil"] = json!(limit + chrono::Duration::days(30));
        h.casework.reset().await;
        h.observation(answer(200, decision.clone())).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/review-requests/{REQUEST}/cancel")))
            .and(query_param("accessProfile", "coordinator-producer"))
            .and(header("authorization", "Bearer fixture-token"))
            .respond_with(answer(
                200,
                json!({"outcome":"already-terminal","result":decision}),
            ))
            .expect(u64::from(!on_time))
            .mount(&h.casework)
            .await;
        let restarted = Arc::new(Store::connect(&h.url, &h.namespace).await.unwrap());
        h.drain(&Worker::new(restarted.clone(), h.adapters.clone()))
            .await;
        let finished = restarted.inspect(run, &h.binding()).await.unwrap();
        assert_eq!(finished.run.state, "finished");
        assert!(finished.follow_up.is_none());
        let output = finished.run.output.unwrap();
        if on_time {
            assert_eq!(finished.run.outcome.as_deref(), Some("review-result"));
            assert_eq!(output["resultId"], RESULT);
        } else {
            assert_eq!(
                finished.run.outcome.as_deref(),
                Some("timeout-withdrawal-result")
            );
            assert_eq!(output["outcome"], "already-terminal");
            assert_eq!(output["result"]["resultId"], RESULT);
        }
        h.casework.verify().await;
    }
}

#[tokio::test]
async fn the_run_deadline_hands_an_unread_decision_to_the_review_office() {
    let h = Harness::new().await;
    h.submit_response(accepted()).await;
    h.observation(ResponseTemplate::new(202).insert_header("traceparent", support::TRACE))
        .await;
    let run = h.start().await;
    h.drain(&h.worker()).await;
    // Casework holds an approval, but the run ends before anyone reads it.
    h.casework.reset().await;
    h.observation(answer(200, result("approved"))).await;
    h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second'; UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'; UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'").await;
    h.drain(&h.worker()).await;
    let expired = h.store.inspect(run, &h.binding()).await.unwrap();
    assert_eq!(expired.run.state, "expired");
    assert!(expired.run.outcome.is_none());
    let handover = expired.follow_up.unwrap();
    assert_eq!(handover.office, "review");
    assert!(handover.resolved_at.is_none());
    assert!(h.casework.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn pending_and_unavailable_review_reads_preserve_the_product_retry_floor() {
    for (status, hint, expected_state) in [
        (202, "120", "running"),
        (429, "120", "running"),
        (503, "120", "running"),
        (202, "999999", "attention"),
        (503, "invalid", "attention"),
    ] {
        let h = Harness::new().await;
        h.submit_response(accepted()).await;
        h.observation(
            ResponseTemplate::new(status)
                .insert_header("traceparent", support::TRACE)
                .insert_header("retry-after", hint),
        )
        .await;
        let run = h.start().await;
        h.drain(&h.worker()).await;
        let inspection = h.store.inspect(run, &h.binding()).await.unwrap();
        assert_eq!(inspection.run.state, expected_state);
        assert_eq!(inspection.waits[0].observations, 1);
        if expected_state == "running" {
            assert!((inspection.waits[0].not_before - chrono::Utc::now()).num_seconds() >= 115);
        } else {
            assert_eq!(
                inspection.run.failure_code.as_deref(),
                Some("completion-unusable-retry-after")
            );
        }
        assert!(!inspection.run.uncertain);
    }
}
