// SPDX-License-Identifier: Apache-2.0
//! A handover that needs source confirmation closes only when the service that
//! issued the receipt reports the declared state for that exact receipt.
//! Real HTTP and durable PostgreSQL.
#![cfg(feature = "postgres-test")]
#[path = "support/database_clock.rs"]
mod database_clock;
mod support;

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use async_trait::async_trait;
use registry_coordinator::{
    definition::Definition,
    external_http::{ExternalHttpConnection, ServiceFunctionConfig},
    protocol::{AdapterSet, CallOutcome, CallRequest, FunctionAttempt},
    reason::{CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    store::{Actor, Store},
    worker::Worker,
};
use registry_platform_httputil::client::StaticToken;
use serde_json::{json, Value};
use uuid::Uuid;
use wiremock::{
    matchers::{header, method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

/// Long enough for a pattern that takes long to check.
const RECEIPT: &str = "receipt-canary-0000000000000000000000000000000000000000000001";
const RECORD: &str = "record-canary-0001";
const REVISION: &str = "4";
const TOKEN: &str = "synthetic-function-host-token-canary";
const BINDING: &str = "issued-grant-binding";

/// The runtime's service function adapter. `rebound` stands for a deployment
/// whose connection no longer is the one that issued the receipt.
struct FunctionAdapter {
    connection: ExternalHttpConnection,
    rebound: Arc<AtomicBool>,
}

#[async_trait]
impl AdapterSet for FunctionAdapter {
    fn binding_digest(&self) -> &str {
        if self.rebound.load(Ordering::SeqCst) {
            "another-binding"
        } else {
            BINDING
        }
    }

    async fn call(&self, _request: &CallRequest) -> CallOutcome {
        panic!("only the function is called")
    }

    async fn call_function_attempt(
        &self,
        request: &CallRequest,
        attempt: &FunctionAttempt<'_>,
        final_attempt: bool,
    ) -> CallOutcome {
        let key = request.idempotency_key.as_deref().unwrap();
        self.connection
            .function_command(&request.input, key, final_attempt, attempt)
            .await
    }

    async fn read_function_receipt(
        &self,
        _request: &CallRequest,
        attempt: &FunctionAttempt<'_>,
        receipt: &[(&str, &str)],
    ) -> CallOutcome {
        self.connection.function_receipt(receipt, attempt).await
    }
}

struct Harness {
    server: MockServer,
    store: Arc<Store>,
    adapters: Arc<FunctionAdapter>,
    definition: Definition,
    url: String,
    namespace: String,
}

fn project() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/follow-up-confirmation")
}

fn operator() -> Actor {
    Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: "synthetic-operator".into(),
        client_id: "synthetic-operator-client".into(),
        operator: true,
    }
}

fn reason() -> CoordinatorReason {
    CoordinatorReason {
        reason_code: CoordinatorReasonCode::SettledOutOfBand,
        operator_reference: None,
    }
}

fn source(state: &str) -> Value {
    json!({"receiptId":RECEIPT,"recordId":RECORD,"revision":REVISION,"state":state,
        "observedAt":"2020-05-02T10:00:00Z"})
}

fn revoked() -> Value {
    let mut body = source("revoked");
    body["revokedAt"] = json!("2020-05-01T10:00:00Z");
    body
}

impl Harness {
    /// A run that has issued its receipt and left the handover open, or one
    /// whose issuing call answered with `status`.
    async fn new(status: u16) -> (Self, Uuid) {
        let definition = Definition::load(&project()).expect("the fixture compiles");
        Self::with(definition, status).await
    }

    async fn with(definition: Definition, status: u16) -> (Self, Uuid) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/functions/issue-grant"))
            .respond_with(
                ResponseTemplate::new(status).set_body_json(
                    json!({"receiptId":RECEIPT,"recordId":RECORD,"revision":REVISION}),
                ),
            )
            .mount(&server)
            .await;
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("disposable PostgreSQL is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
        store.migrate().await.unwrap();
        let config: ServiceFunctionConfig = serde_json::from_value(json!({
            "baseUrl":server.uri(), "function":"issue-grant",
            "responseSchema":{"type":"object"},
            "authorization":{
                "tokenEndpoint":"http://127.0.0.1:9999/token",
                "clientId":"coordinator-functions",
                "clientAssertionAudience":"http://127.0.0.1:9999",
                "signingKeyRef":"secret:file/function-client-key",
                "resource":"urn:example:custody-functions", "scopes":["functions:invoke"]
            }
        }))
        .unwrap();
        let tokens = Arc::new(StaticToken::new(TOKEN).unwrap());
        let adapters = Arc::new(FunctionAdapter {
            connection: ExternalHttpConnection::service_function(&config, tokens).unwrap(),
            rebound: Arc::default(),
        });
        let run = store
            .admit(
                &definition,
                json!({"recordId":RECORD,"revision":REVISION}),
                "issuing-producer",
                &Uuid::new_v4().to_string(),
                BINDING,
            )
            .await
            .unwrap();
        let worker = Worker::new(store.clone(), adapters.clone());
        let mut quiet = false;
        for _ in 0..8 {
            if !worker.tick().await.unwrap() {
                quiet = true;
                break;
            }
        }
        assert!(quiet, "bounded workflow did not quiesce");
        (
            Self {
                server,
                store,
                adapters,
                definition,
                url,
                namespace,
            },
            run,
        )
    }

    async fn answer(&self, status: u16, body: Value) {
        self.server.reset().await;
        Mock::given(method("GET"))
            .and(path("/functions/issue-grant"))
            .and(query_param("receiptId", RECEIPT))
            .and(query_param("recordId", RECORD))
            .and(query_param("revision", REVISION))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&self.server)
            .await;
    }

    async fn confirm(&self, run: Uuid) -> Result<Value, String> {
        self.store
            .confirm_follow_up_owned(run, &operator(), &reason(), self.adapters.as_ref())
            .await
            .map(|inspection| serde_json::to_value(inspection).unwrap())
            .map_err(|error| error.code.to_string())
    }

    async fn inspect(&self, run: Uuid) -> Value {
        serde_json::to_value(self.store.inspect(run, BINDING).await.unwrap()).unwrap()
    }

    /// Every request since the last reset was the read, never the write.
    async fn reads(&self) -> usize {
        let requests = self.server.received_requests().await.unwrap();
        assert!(requests
            .iter()
            .all(|request| request.method.as_str() == "GET"));
        requests.len()
    }
}

#[tokio::test]
async fn only_the_declared_state_of_the_exact_receipt_closes_the_handover() {
    let (h, run) = Harness::new(200).await;
    let before = h.inspect(run).await;
    assert_eq!(before["run"]["state"], "finished");
    assert!(before["followUp"]["resolvedAt"].is_null());

    let mut unverified = revoked();
    unverified.as_object_mut().unwrap().remove("revokedAt");
    let mut later = revoked();
    later["revokedAt"] = json!("2020-05-03T10:00:00Z");
    let mut extra = revoked();
    extra["note"] = json!("extra");
    let mut unreadable_time = revoked();
    unreadable_time["observedAt"] = json!("yesterday");
    let mut open = vec![
        (200, source("active")),
        (200, source("expired")),
        (200, unverified),
        (200, later),
        (200, extra),
        (200, unreadable_time),
        (201, revoked()),
        (401, revoked()),
        (403, revoked()),
        (404, revoked()),
        (410, revoked()),
        (503, revoked()),
    ];
    // A time alone does not close: the state must be the declared one.
    for state in ["active", "expired"] {
        let mut other = revoked();
        other["state"] = json!(state);
        open.push((200, other));
    }
    let mut future = revoked();
    future["observedAt"] = json!("2999-01-01T00:00:00Z");
    open.push((200, future));
    for member in ["receiptId", "recordId", "revision"] {
        let mut other = revoked();
        other[member] = json!("another");
        open.push((200, other));
    }
    for (status, body) in open {
        h.answer(status, body.clone()).await;
        let code = h.confirm(run).await.expect_err("the handover stays open");
        assert_eq!(
            code,
            if status == 503 {
                "observation-unavailable"
            } else {
                "handover-refused"
            },
            "{status} {body}"
        );
        assert_eq!(h.reads().await, 1);
        assert_eq!(h.inspect(run).await["followUp"], before["followUp"]);
    }

    h.answer(200, revoked()).await;
    let closed = h.confirm(run).await.expect("the revocation is verified");
    assert!(closed["followUp"]["resolvedAt"].is_string());
    assert_eq!(closed["followUp"]["office"], before["followUp"]["office"]);
    assert_eq!(closed["followUp"]["work"], before["followUp"]["work"]);
    assert_eq!(closed["run"]["state"], before["run"]["state"]);
    assert_eq!(closed["run"]["outcome"], before["run"]["outcome"]);
    assert_eq!(closed["effects"], before["effects"]);
    assert_eq!(h.reads().await, 1);
    for canary in [RECEIPT, TOKEN] {
        assert!(!closed["followUp"].to_string().contains(canary));
    }

    // A repeat after closing reads nothing and changes nothing.
    assert_eq!(
        h.confirm(run).await.unwrap()["followUp"],
        closed["followUp"]
    );
    assert_eq!(h.reads().await, 1);
}

/// The issued receipt has the schema of the author, and nothing can end a slow
/// check. While two people wait for theirs, a third request is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_slow_checks_of_a_saved_receipt_stop_no_other_request() {
    // The library tries a million ways for each of these patterns with the
    // receipt of this file, and then goes on to the next branch.
    const SLOW_BRANCH: &str = r"{type: string, pattern: '^receipt-canary-((0|00)\2?)+$'}";
    let folder = tempfile::tempdir().unwrap();
    for file in std::fs::read_dir(project()).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), folder.path().join(file.file_name())).unwrap();
    }
    let path = folder.path().join("workflow.yaml");
    let workflow = std::fs::read_to_string(&path).unwrap();
    let field = "receiptId: {type: string, ";
    assert_eq!(workflow.matches(field).count(), 1);
    let slow = [SLOW_BRANCH; 8].join(", ");
    let slow = format!("{field}anyOf: [{slow}, {{type: string}}], ");
    std::fs::write(&path, workflow.replace(field, &slow)).unwrap();
    let mut cases = Vec::new();
    for _ in 0..2 {
        // An installed package can have a pattern that a new one cannot have.
        let definition = Definition::load_installed(folder.path()).unwrap();
        let (h, run) = Harness::with(definition, 200).await;
        h.answer(200, revoked()).await;
        cases.push((Arc::new(h), run));
    }

    let mut stopped = Vec::new();
    for request in ["inspect", "confirm"] {
        let busy: Vec<_> = cases
            .iter()
            .cloned()
            .map(|(h, run)| {
                tokio::spawn(async move {
                    match request {
                        "inspect" => h.inspect(run).await,
                        _ => h.confirm(run).await.unwrap(),
                    }
                })
            })
            .collect();
        // They are at their check by then, which takes at least a second.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (h, run) = cases[0].clone();
        let third = tokio::spawn(async move { h.store.status(run).await.unwrap() });
        assert_eq!(third.await.unwrap().state, "finished");
        // A confirmation asks the service only after its check.
        let mut asked = 0;
        for (h, _) in &cases {
            asked += h.reads().await;
        }
        if asked > 0 || busy.iter().any(|slow| slow.is_finished()) {
            stopped.push(request);
        }
        for slow in busy {
            let inspected = slow.await.unwrap();
            assert_eq!(inspected["effects"][0]["state"], "accepted", "{inspected}");
        }
    }
    assert!(stopped.is_empty(), "stopped the others: {stopped:?}");
}

/// The service stamps its answer with its own clock.
#[tokio::test]
async fn a_service_clock_slightly_ahead_still_confirms_the_work() {
    let (h, run) = Harness::new(200).await;
    let ahead = |minutes: i64| {
        let mut body = revoked();
        body["observedAt"] = json!(chrono::Utc::now() + chrono::Duration::minutes(minutes));
        body
    };
    h.answer(200, ahead(6)).await;
    assert_eq!(h.confirm(run).await, Err("handover-refused".into()));
    assert!(h.inspect(run).await["followUp"]["resolvedAt"].is_null());
    h.answer(200, ahead(4)).await;
    let closed = h.confirm(run).await.expect("the revocation is verified");
    assert!(closed["followUp"]["resolvedAt"].is_string());
}

/// A function gateway admits a Coordinator call only with its run context.
#[tokio::test]
async fn the_receipt_read_carries_the_issuing_call_context() {
    let (h, run) = Harness::new(200).await;
    let issued = h.server.received_requests().await.unwrap();
    assert_eq!(issued.len(), 1);
    h.answer(200, revoked()).await;
    h.confirm(run).await.expect("the revocation is confirmed");
    let read = h.server.received_requests().await.unwrap();
    assert_eq!(read.len(), 1);
    let header = |request: &wiremock::Request, name: &str| {
        let mut values = request.headers.get_all(name).iter();
        let value = values
            .next()
            .unwrap_or_else(|| panic!("{name} is required"))
            .to_str()
            .unwrap()
            .to_owned();
        assert!(values.next().is_none(), "one {name}");
        value
    };
    assert_eq!(header(&read[0], "registry-run-id"), run.to_string());
    for name in [
        "registry-run-id",
        "registry-run-step",
        "registry-run-attempt",
    ] {
        assert_eq!(header(&read[0], name), header(&issued[0], name), "{name}");
    }
    let remaining: u64 = header(&read[0], "registry-run-timeout").parse().unwrap();
    assert!((1..=10_000).contains(&remaining), "{remaining}");
    assert!(!read[0].headers.contains_key("idempotency-key"));
}

/// The same procedure, whose ending lets a person close its work.
fn closed_by_a_person() -> Definition {
    let dir = tempfile::tempdir().unwrap();
    for file in ["procedure.bpmn", "functions.rhai"] {
        std::fs::copy(project().join(file), dir.path().join(file)).unwrap();
    }
    let workflow = std::fs::read_to_string(project().join("workflow.yaml")).unwrap();
    let confirmation = "confirmation: {receipt: issue, state: revoked, at: revokedAt}";
    assert_eq!(workflow.matches(confirmation).count(), 1);
    let workflow = workflow.replace(confirmation, "resolution: recorded-reference");
    std::fs::write(dir.path().join("workflow.yaml"), workflow).unwrap();
    Definition::load(dir.path()).expect("an ending can choose a person")
}

#[tokio::test]
async fn a_person_closes_the_work_of_an_ending_that_allows_it_after_a_change() {
    let manual = CoordinatorReason {
        reason_code: CoordinatorReasonCode::SettledOutOfBand,
        operator_reference: Some(OperatorReference::parse("OFFICE-1").unwrap()),
    };
    let (h, run) = Harness::with(closed_by_a_person(), 200).await;
    let open = h.inspect(run).await;
    assert_eq!(open["run"]["state"], "finished");
    assert_eq!(open["followUp"]["resolution"], "recorded-reference");
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    // Open work keeps the personal data of the case, and closed work does not.
    let erase = || async {
        let cutoff = database_clock::retention_cutoff(&client).await;
        h.store
            .retain_terminal(cutoff, 10, &operator())
            .await
            .unwrap()
    };
    assert_eq!(erase().await, 0);
    // No service confirms this work.
    assert_eq!(h.confirm(run).await, Err("handover-refused".into()));
    let closed = h
        .store
        .resolve_follow_up_owned(run, &operator(), &manual)
        .await
        .unwrap();
    let closed = serde_json::to_value(closed).unwrap();
    assert_eq!(closed["followUp"]["resolvedBy"], "person", "{closed}");
    assert_eq!(closed["run"]["state"], "finished");
    assert_eq!(erase().await, 1);
    assert_eq!(erase().await, 0);
    let erased = h.inspect(run).await;
    assert_eq!(erased["recovery"]["reason"], "payload-erased", "{erased}");

    // A call without a known result keeps the work open for a person too.
    let (h, run) = Harness::with(closed_by_a_person(), 503).await;
    assert_eq!(h.inspect(run).await["run"]["uncertain"], true);
    let refused = h
        .store
        .resolve_follow_up_owned(run, &operator(), &manual)
        .await
        .unwrap_err();
    assert_eq!(refused.code, "handover-call-uncertain");
}

#[tokio::test]
async fn a_manual_reference_never_closes_source_confirmed_work() {
    let (h, run) = Harness::new(200).await;
    h.answer(200, revoked()).await;
    let manual = CoordinatorReason {
        reason_code: CoordinatorReasonCode::SettledOutOfBand,
        operator_reference: Some(OperatorReference::parse("OFFICE-1").unwrap()),
    };
    let resolved = h
        .store
        .resolve_follow_up_owned(run, &operator(), &manual)
        .await
        .map(|_| ())
        .map_err(|error| error.code.to_string());
    assert_eq!(resolved, Err("handover-refused".into()));
    let confirmed = h
        .store
        .confirm_follow_up_owned(run, &operator(), &manual, h.adapters.as_ref())
        .await
        .map(|_| ())
        .map_err(|error| error.code.to_string());
    assert_eq!(confirmed, Err("handover-refused".into()));
    assert_eq!(h.reads().await, 0);
    assert!(h.inspect(run).await["followUp"]["resolvedAt"].is_null());
}

#[tokio::test]
async fn a_caller_without_operator_authority_reads_nothing() {
    let (h, run) = Harness::new(200).await;
    h.answer(200, revoked()).await;
    let caller = Actor {
        operator: false,
        ..operator()
    };
    let refused = h
        .store
        .confirm_follow_up_owned(run, &caller, &reason(), h.adapters.as_ref())
        .await
        .map(|_| ())
        .map_err(|error| error.code.to_string());
    assert_eq!(refused, Err("access.denied".into()));
    assert_eq!(h.reads().await, 0);
}

#[tokio::test]
async fn a_changed_binding_reads_nothing_and_stays_open() {
    let (h, run) = Harness::new(200).await;
    h.answer(200, revoked()).await;
    h.adapters.rebound.store(true, Ordering::SeqCst);
    assert_eq!(h.confirm(run).await, Err("binding-conflict".into()));
    assert_eq!(h.reads().await, 0);
    assert!(h.inspect(run).await["followUp"]["resolvedAt"].is_null());
}

#[tokio::test]
async fn an_unknown_issuing_call_cannot_be_confirmed_or_replayed() {
    let (h, run) = Harness::new(500).await;
    h.answer(200, revoked()).await;
    assert_eq!(h.confirm(run).await, Err("handover-call-uncertain".into()));
    assert_eq!(h.reads().await, 0);
}

/// Answer the read slowly, so something else can happen while it is in flight.
async fn answer_slowly(h: &Harness) {
    h.server.reset().await;
    Mock::given(method("GET"))
        .and(path("/functions/issue-grant"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(revoked())
                .set_delay(Duration::from_millis(1500)),
        )
        .mount(&h.server)
        .await;
}

#[tokio::test]
async fn a_hold_placed_during_the_read_keeps_the_handover_open() {
    let (h, run) = Harness::new(200).await;
    answer_slowly(&h).await;
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    let hold = async {
        while h.server.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let sql = format!(
            "UPDATE {}.control SET restore_hold=true WHERE id",
            h.namespace
        );
        assert_eq!(client.execute(&sql, &[]).await.unwrap(), 1);
    };
    let (confirmed, ()) = tokio::join!(h.confirm(run), hold);
    assert_eq!(confirmed, Err("restore-hold".into()));
    assert!(h.inspect(run).await["followUp"]["resolvedAt"].is_null());
}

#[tokio::test]
async fn a_competing_confirmation_closes_the_handover_once() {
    let (h, run) = Harness::new(200).await;
    answer_slowly(&h).await;
    let (first, second) = tokio::join!(h.confirm(run), h.confirm(run));
    let first = first.expect("one confirmation closes the handover");
    let second = second.expect("the other reports it closed");
    assert!(first["followUp"]["resolvedAt"].is_string());
    assert_eq!(first["followUp"], second["followUp"]);
    assert_eq!(h.reads().await, 2);
}

#[tokio::test]
async fn a_restarted_runtime_confirms_the_retained_receipt() {
    let (h, run) = Harness::new(200).await;
    h.answer(200, revoked()).await;
    let reopened = Store::connect(&h.url, &h.namespace).await.unwrap();
    reopened.migrate().await.unwrap();
    let closed = reopened
        .confirm_follow_up_owned(run, &operator(), &reason(), h.adapters.as_ref())
        .await
        .unwrap();
    assert!(closed.follow_up.unwrap().resolved_at.is_some());
    assert_eq!(
        closed.run.workflow_revision, h.definition.digest,
        "the run keeps its admitted definition"
    );
    assert_eq!(h.reads().await, 1);
}

#[tokio::test]
async fn the_confirmation_answer_says_whether_the_caller_may_retry() {
    let (h, run) = Harness::new(200).await;
    h.answer(200, revoked()).await;
    let office = support::operator_http::OperatorHttp::new(
        &project(),
        &h.definition.workflow.id,
        h.store.clone(),
        h.adapters.clone(),
    )
    .await;
    let closed = office
        .post(
            run,
            "confirm-follow-up",
            json!({"reasonCode":"settled-out-of-band"}),
        )
        .await;
    assert!(closed["followUp"]["resolvedAt"].is_string());
    assert_eq!(closed["recovery"]["retryAuthorized"], true, "{closed}");
}

/// The service's answer closes this work. A person's statement at the same
/// moment is refused, whichever comes first.
#[tokio::test]
async fn a_matching_receipt_wins_over_a_person_who_closes_at_the_same_time() {
    let (h, run) = Harness::new(200).await;
    answer_slowly(&h).await;
    let manual = CoordinatorReason {
        reason_code: CoordinatorReasonCode::SettledOutOfBand,
        operator_reference: Some(OperatorReference::parse("OFFICE-1").unwrap()),
    };
    let actor = operator();
    let (confirmed, resolved) = tokio::join!(
        h.confirm(run),
        h.store.resolve_follow_up_owned(run, &actor, &manual)
    );
    let confirmed = confirmed.expect("the receipt closes the handover");
    assert_eq!(confirmed["followUp"]["resolvedBy"], "service");
    assert_eq!(confirmed["run"]["followUpResolvedBy"], "service");
    assert_eq!(resolved.unwrap_err().code, "handover-refused");
    let after = h
        .store
        .resolve_follow_up_owned(run, &actor, &manual)
        .await
        .unwrap_err();
    assert!(after.message.contains("already closed"), "{after}");
    assert_eq!(h.inspect(run).await["followUp"], confirmed["followUp"]);
}
