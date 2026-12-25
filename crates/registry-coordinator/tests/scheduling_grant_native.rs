// SPDX-License-Identifier: Apache-2.0
//! A booking in doubt against an independently built Scheduling, after the
//! task grant of the booking has ended there.
#![cfg(feature = "postgres-test")]

#[path = "support/breg_service.rs"]
mod breg_service;
#[allow(dead_code)]
#[path = "support/every_command.rs"]
mod every_command;
mod support;

use breg_service::LostResponse;
use chrono::{Duration, Timelike, Utc};
use every_command::project_that_sends;
use registry_coordinator::{
    adapters::{ConnectionConfig, HttpAdapters, RuntimeConfig, TaskAuthorityConfig},
    definition::Definition,
    protocol::AdapterSet,
    reason::{CoordinatorReason, CoordinatorReasonCode},
    runtime::SchedulingConnectionConfig,
    store::{Actor, RunStatus, Store},
    worker::Worker,
};
use serde_json::{json, Value};
use std::{path::Path, sync::Arc};
use support::scheduling::{Scheduling, AUDIENCE};
use wiremock::{
    matchers::{body_string_contains, method, path},
    Mock, MockServer, ResponseTemplate,
};

const GRANT: &str = "00000000-0000-4000-8000-000000000003";

fn issued(token: String) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": 40,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"
    }))
}

/// The first exchange answers with a grant that is good, and each later one
/// with a grant that has ended. Every other token is for the same caller
/// without a grant.
async fn token_endpoint(scheduling: &Scheduling, grant_ends: i64) -> MockServer {
    let endpoint = MockServer::start().await;
    let exchange = || Mock::given(method("POST")).and(body_string_contains("token-exchange"));
    exchange()
        .respond_with(issued(scheduling.agent_token_text(grant_ends)))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&endpoint)
        .await;
    exchange()
        .respond_with(issued(
            scheduling.agent_token_text(Utc::now().timestamp() - 60),
        ))
        .with_priority(2)
        .mount(&endpoint)
        .await;
    Mock::given(method("POST"))
        .respond_with(issued(scheduling.reader_token_text()))
        .with_priority(3)
        .mount(&endpoint)
        .await;
    endpoint
}

/// Coordinator still takes the grant for good, as it does when the clock of
/// Scheduling is ahead or the grant ends on the way.
async fn task_authority(grant_ends: i64) -> MockServer {
    let authority = MockServer::start().await;
    let (assertion, expires) =
        support::grant_assertion(GRANT, grant_ends, "approved-agent", AUDIENCE);
    Mock::given(method("POST"))
        .and(path(format!("/v1/task-grants/{GRANT}/assertion")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("traceparent", support::TRACE)
                .set_body_json(json!({"assertion": assertion, "expiresAt": expires,
                    "grantExpiresAt": grant_ends})),
        )
        .mount(&authority)
        .await;
    authority
}

async fn runtime(
    root: &Path,
    tokens: &MockServer,
    authority: &MockServer,
    scheduling: &str,
) -> RuntimeConfig {
    let issuer = support::issuer().await;
    let mut config = support::config(root, &issuer, scheduling, scheduling);
    issuer.stop().await;
    let mut observation = config.connections["applications"]
        .authorization()
        .unwrap()
        .clone();
    observation.token_endpoint = format!("{}/token", tokens.uri()).parse().unwrap();
    observation.resource = AUDIENCE.into();
    observation.scopes = vec!["scheduling:read".into()];
    let mut booking = observation.clone();
    booking.scopes.push("scheduling:book".into());
    booking.task_authority = Some(TaskAuthorityConfig {
        base_url: authority.uri().parse().unwrap(),
        issuer: "https://casework.example".into(),
        subject: "approved-agent".into(),
        exchange_audience: "urn:example:exchange".into(),
        bootstrap_resource: "urn:example:casework".into(),
    });
    config.connections.insert(
        "product".into(),
        ConnectionConfig::Scheduling(Box::new(SchedulingConnectionConfig {
            maximum_concurrent_calls: None,
            base_url: scheduling.parse().unwrap(),
            authorization: booking,
            observation_authorization: Some(observation),
        })),
    );
    config
}

async fn booking(scheduling: &Scheduling, grant_ends: i64) -> Value {
    let reader = scheduling.reader_token();
    let catalogue = scheduling
        .client
        .get_scheduling(scheduling.auth(&reader))
        .await
        .unwrap()
        .value;
    let start = (Utc::now() + Duration::days(2))
        .with_hour(14)
        .and_then(|time| time.with_minute(0))
        .and_then(|time| time.with_second(0))
        .and_then(|time| time.with_nanosecond(0))
        .unwrap();
    json!({
        "grant": {"id": GRANT, "expiresAt": grant_ends},
        "appointment": {"admission": {
            "offering": "registry-update-30",
            "start": start,
            "party": {"recipients": 1, "attendees": 1},
            "channel": "public",
            "duplicateKey": "synthetic-ended-grant-subject",
            "policyRevision": catalogue.policy_revision,
            "capabilities": [],
            "prerequisites": [],
            "externalReferences": []
        }}
    })
}

async fn booked(scheduling: &Scheduling) -> i64 {
    scheduling
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_claims WHERE kind='booking' AND state='active'",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

fn assert_in_doubt(status: &RunStatus, code: &str) {
    assert_eq!(status.state, "attention", "{code}");
    assert!(status.uncertain, "{code}");
    assert_eq!(status.failure_code.as_deref(), Some(code));
    assert_eq!(status.outcome, None, "{code}");
}

/// Scheduling checks the grant before it looks for an earlier answer. Its
/// refusal of the repeat says nothing about the booking that it already made,
/// so the doubt stays until the receipt of that booking ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native Scheduling and PostgreSQL prerequisites; run products/coordinator/scripts/test-postgres.sh"]
async fn a_booking_stays_in_doubt_when_its_grant_ended_before_the_repeat() {
    // No event is needed here, so nothing listens where they would go.
    let scheduling = Scheduling::start("http://127.0.0.1:1").await;
    let grant_ends = Utc::now().timestamp() + 600;
    let tokens = token_endpoint(&scheduling, grant_ends).await;
    let authority = task_authority(grant_ends).await;
    let mut proxy = LostResponse::start_appointment(&scheduling.base_url);
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let runtime = runtime(root.path(), &tokens, &authority, &proxy.base_url).await;
    let (project, _) = project_that_sends("scheduling.create-appointment/v1");
    let definition = Definition::load(project.path()).unwrap();
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
        .expect("owned disposable Coordinator PostgreSQL");
    let store = Arc::new(
        Store::connect(&url, &runtime.namespace)
            .await
            .unwrap()
            .with_connections(&runtime.connections),
    );
    store.migrate().await.unwrap();
    let adapters = Arc::new(HttpAdapters::new(&runtime).unwrap());
    let binding = adapters.binding_digest_for(&definition.workflow);
    let worker = Worker::new(store.clone(), adapters.clone());
    let owner = Actor {
        issuer: "https://institution.example.invalid".into(),
        subject: "producer".into(),
        client_id: "producer-client".into(),
        operator: false,
    };
    let looked = CoordinatorReason {
        reason_code: CoordinatorReasonCode::ReceiverRecovered,
        operator_reference: None,
    };

    let input = booking(&scheduling, grant_ends).await;
    let run = store
        .admit_owned(&definition, input, &owner, "one-booking", &binding)
        .await
        .unwrap();
    assert!(worker.tick().await.unwrap(), "the booking is sent");
    assert_in_doubt(&store.status(run).await.unwrap(), "transport-uncertain");
    assert_eq!(booked(&scheduling).await, 1);

    store
        .retry_same_owned(run, &binding, &owner, &looked)
        .await
        .unwrap();
    assert!(worker.tick().await.unwrap(), "the booking is sent again");
    let sent = proxy.observations();
    let sent = sent["commands"].as_array().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["key"], sent[1]["key"]);
    assert_eq!(sent[0]["bodyHash"], sent[1]["bodyHash"]);
    assert_eq!(sent[0]["subject"], sent[1]["subject"]);
    assert_eq!(sent[0]["grantExpiresAt"], grant_ends);
    assert!(sent[1]["grantExpiresAt"].as_i64().unwrap() < Utc::now().timestamp());
    assert_eq!(
        sent[1]["responseStatus"], 403,
        "Scheduling refuses the ended grant"
    );
    assert_in_doubt(&store.status(run).await.unwrap(), "product-forbidden");
    assert_eq!(booked(&scheduling).await, 1);

    // The receipt needs no grant, only the caller that made the booking.
    let settled = store
        .reconcile_owned(run, &binding, &owner, &looked, adapters.as_ref())
        .await
        .unwrap();
    assert!(!settled.run.uncertain);
    while worker.tick().await.unwrap() {}
    let ended = store.status(run).await.unwrap();
    assert_eq!(ended.outcome.as_deref(), Some("done"));
    assert!(!ended.uncertain);
    assert_eq!(
        proxy.observations()["commands"].as_array().unwrap().len(),
        2
    );
    assert_eq!(booked(&scheduling).await, 1);

    drop((worker, store, proxy));
    scheduling.stop().await;
}
