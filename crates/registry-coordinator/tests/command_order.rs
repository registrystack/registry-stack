// SPDX-License-Identifier: Apache-2.0
//! The order of every command over its real client: the worker signs in, then
//! the command is marked as sent, then it goes out.
#![cfg(feature = "postgres-test")]
#[path = "support/every_command.rs"]
mod every_command;
#[path = "support/facility_register.rs"]
mod facility_register;
#[path = "support/sent_record.rs"]
#[allow(dead_code)]
mod sent_record;
mod support;
#[path = "support/worker_cli.rs"]
#[allow(dead_code)]
mod worker_cli;

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{Method, Request, Response},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use every_command::{opened, project_that_sends, ID};
use registry_coordinator::{
    adapters::{ConnectionConfig, HttpAdapters},
    definition::{Definition, Workflow},
    operations::descriptors,
    protocol::{AdapterSet, AttemptCaller, CallOutcome, CallRequest, Operation, ReadyCall},
    store::Store,
    worker::Worker,
};
use serde_json::{json, Value};
use support::TRACE;
use uuid::Uuid;

const TOKEN: &str = "/token";
/// Who signs in for a command. No row shows it.
const CALLER: &str = "synthetic-caller";
/// The end of the task grant in `project_that_sends`.
const GRANT_ENDS: i64 = 1_900_000_000;

/// These two read what they need inside the send, after the mark, and neither has
/// a sign-in of its own. An evaluation looks up its address and reads its secret.
/// An Evidence request reads its secrets and its enrollment again.
///
/// Evidence is not run here, because these products cannot take its request.
/// `a_restart_consumes_only_the_committed_fresh_finding_and_never_resends` in
/// `src/evidence_tests.rs` stops its worker while the request is on its way,
/// finds the step marked, and counts one request. No test covers a stop between
/// the mark and the request, which leaves a doubt although nothing was sent.
const AFTER_THE_MARK: [&str; 2] = ["evaluation.evaluate/v1", "evidence.request-and-verify/v1"];

#[derive(Clone, Debug, PartialEq)]
enum Seen {
    SignIn { marked: bool },
    Read { marked: bool },
    Command { marked: bool },
}

/// The sign-in and all products on one address. Each request notes whether the
/// step was marked as sent when it arrived. No command gets a usable answer.
#[derive(Clone)]
struct Products {
    url: String,
    namespace: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Products {
    async fn marked(&self) -> bool {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        let query = format!(
            "SELECT uncertain FROM {}.jobs WHERE state='leased'",
            self.namespace
        );
        client.query_one(&query, &[]).await.unwrap().get(0)
    }
}

async fn answer(State(products): State<Products>, request: Request<Body>) -> Response<Body> {
    let marked = products.marked().await;
    let (method, path) = (request.method().clone(), request.uri().path().to_owned());
    to_bytes(request.into_body(), 65_536).await.unwrap();
    let (seen, status, body) = if path == TOKEN {
        let claims = json!({"iss": "https://issuer.example", "sub": CALLER}).to_string();
        let access = format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims));
        let token = json!({"access_token": access, "token_type": "Bearer",
            "expires_in": 3600,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"});
        (Seen::SignIn { marked }, 200, token)
    } else if path == format!("/v1/task-grants/{ID}/assertion") {
        let (assertion, ends) =
            support::grant_assertion(ID, GRANT_ENDS, "approved-agent", "urn:example:applications");
        let body = json!({"assertion": assertion, "expiresAt": ends, "grantExpiresAt": GRANT_ENDS});
        (Seen::SignIn { marked }, 200, body)
    } else if method == Method::GET {
        let body = match path.as_str() {
            "/v1/registry" => facility_register::registry(),
            path if path == format!("/v1/proposals/{ID}") => facility_register::draft(ID),
            other => panic!("nothing reads {other}"),
        };
        (Seen::Read { marked }, 200, body)
    } else {
        (Seen::Command { marked }, 500, json!({}))
    };
    products.seen.lock().unwrap().push(seen);
    Response::builder()
        .status(status)
        .header("traceparent", TRACE)
        .header("cache-control", "no-store")
        .header("vary", "authorization, accept")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// Answers the step that opens what the next step cancels.
struct Opens(String);

#[async_trait]
impl AdapterSet for Opens {
    fn binding_digest(&self) -> &str {
        &self.0
    }

    async fn prepare(&self, _: &CallRequest) -> Result<Option<Vec<u8>>, CallOutcome> {
        Ok(Some(b"synthetic".to_vec()))
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        CallOutcome::Success(opened(request.operation).expect("an opening step"))
    }
}

/// Takes two seconds before the look-up of a command, and never ends that one.
#[derive(Default)]
struct SlowThenSilent {
    prepared_for: Mutex<Option<Duration>>,
}

struct Lasted<'a>(Instant, &'a Mutex<Option<Duration>>);

impl Drop for Lasted<'_> {
    fn drop(&mut self) {
        *self.1.lock().unwrap() = Some(self.0.elapsed());
    }
}

#[async_trait]
impl AdapterSet for SlowThenSilent {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    fn binding_digest_for(&self, _: &Workflow) -> String {
        std::thread::sleep(Duration::from_secs(2));
        self.binding_digest().to_owned()
    }

    async fn ready_call<'a>(
        &'a self,
        _: &'a CallRequest,
        _: Option<&'a [u8]>,
        _: bool,
        _: AttemptCaller<'a>,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        let _lasted = Lasted(Instant::now(), &self.prepared_for);
        std::future::pending().await
    }

    async fn call(&self, _: &CallRequest) -> CallOutcome {
        panic!("nothing is ready to be sent")
    }
}

/// Signs in at once, then sends a command that may take six seconds. When it is
/// `silent`, the start of the attempt takes two seconds, the command may take
/// one, and no answer comes.
#[derive(Default)]
struct SignsIn {
    silent: bool,
    sent: Mutex<usize>,
}

#[async_trait]
impl AdapterSet for SignsIn {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    fn binding_digest_for(&self, _: &Workflow) -> String {
        if self.silent {
            std::thread::sleep(Duration::from_secs(2));
        }
        self.binding_digest().to_owned()
    }

    async fn ready_call<'a>(
        &'a self,
        request: &'a CallRequest,
        _: Option<&'a [u8]>,
        _: bool,
        _: AttemptCaller<'a>,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        Ok(ReadyCall::new(
            request.operation,
            Duration::from_secs(if self.silent { 1 } else { 6 }),
            self.call(request),
        ))
    }

    async fn call(&self, _: &CallRequest) -> CallOutcome {
        *self.sent.lock().unwrap() += 1;
        if self.silent {
            std::future::pending::<()>().await;
        }
        CallOutcome::Success(json!({"status": 201, "body": {"billId": "bill-7"}}))
    }
}

/// The settings of a connection to `url` for one operation.
fn connection(operation: Operation, url: &str, authorization: &Value) -> ConnectionConfig {
    let mut authorization = authorization.clone();
    authorization["tokenEndpoint"] = json!(format!("{url}{TOKEN}"));
    let http = json!({"baseUrl": url, "authorization": authorization,
        "responseSchema": {"type": "object", "required": ["status", "body"]}});
    let mut settings = json!({"baseUrl": url, "authorization": authorization});
    match (operation, operation.product()) {
        (Operation::ExternalCommand, _) => {
            settings = http;
            settings["type"] = json!("external-http");
            settings["paths"] = json!(["bills/status"]);
            settings["commandPath"] = json!("bills");
        }
        (Operation::InvokeServiceFunction, _) => {
            settings = http;
            settings["type"] = json!("service-function");
            settings["function"] = json!("draft-notice");
        }
        (Operation::EvaluateDecision, _) => {
            settings = json!({"type": "evaluation", "protocol": "openai-decisions",
                "baseUrl": url, "model": "fixture-alias", "authorization": {"local": {}}});
        }
        (_, "breg") => {
            settings["type"] = json!("breg");
            settings["profile"] = json!("writer");
        }
        (_, "casework") => {
            settings["type"] = json!("casework-review-producer");
            settings["profile"] = json!("writer");
            settings["producer"] = json!("coordinator");
        }
        (_, "scheduling") => {
            settings["type"] = json!("scheduling");
            settings["authorization"]["scopes"] = json!(["scheduling:read", "scheduling:book"]);
            settings["observationAuthorization"] = settings["authorization"].clone();
            settings["authorization"]["taskAuthority"] = json!({"baseUrl": url,
                "issuer": "https://casework.example", "subject": "approved-agent",
                "exchangeAudience": "urn:example:exchange",
                "bootstrapResource": "urn:example:casework"});
        }
        (_, "payments") => {
            settings["type"] = json!("payments");
            settings["paymentConnection"] = json!("payments");
        }
        (_, "messaging") => settings["type"] = json!("messaging"),
        other => panic!("add a connection for {other:?}"),
    }
    serde_json::from_value(settings).unwrap()
}

/// Every command reaches its product only after its mark is saved, and all
/// that the worker needs for it comes before the mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_command_is_signed_in_then_marked_and_then_sent() {
    let database = std::env::var("COORDINATOR_TEST_DATABASE_URL").unwrap();
    let mut sent = 0;
    for name in descriptors().iter().map(|descriptor| descriptor.id) {
        let operation = Operation::from_catalog_id(name).expect("a catalogue operation");
        if !operation.has_dispatch_risk() {
            continue;
        }
        sent += 1;
        if operation == Operation::RequestEvidence {
            assert!(AFTER_THE_MARK.contains(&name));
            continue;
        }
        let (project, input) = project_that_sends(name);
        let definition = Definition::load(project.path()).unwrap();
        let products = Products {
            url: database.clone(),
            namespace: format!("coordinator_{}", Uuid::new_v4().simple()),
            seen: Arc::default(),
        };
        let store = Arc::new(
            Store::connect(&database, &products.namespace)
                .await
                .unwrap(),
        );
        store.migrate().await.unwrap();
        let (url, server) =
            worker_cli::serve(Router::new().fallback(answer).with_state(products.clone())).await;
        let root = tempfile::tempdir().unwrap();
        let issuer = support::issuer().await;
        let mut config = support::config(root.path(), &issuer, &url, &url);
        issuer.stop().await;
        let authorization =
            serde_json::to_value(config.connections["applications"].authorization().unwrap())
                .unwrap();
        let bound = match operation {
            Operation::ExternalCommand => "payments",
            Operation::InvokeServiceFunction => "notices",
            _ => "product",
        };
        config.connections = [(
            bound.to_owned(),
            connection(operation, &url, &authorization),
        )]
        .into();
        let store = Arc::new((*store).clone().with_connections(&config.connections));
        let adapters = Arc::new(HttpAdapters::new(&config).unwrap());
        let binding = adapters.binding_digest_for(&definition.workflow);

        let run = store
            .admit(&definition, input, "synthetic-producer", name, &binding)
            .await
            .unwrap();
        if store.status(run).await.unwrap().step == "open" {
            assert!(Worker::new(store.clone(), Arc::new(Opens(binding.clone())))
                .tick()
                .await
                .unwrap());
        }
        assert!(
            Worker::new(store.clone(), adapters).tick().await.unwrap(),
            "{name}"
        );
        server.abort();

        let status = store.status(run).await.unwrap();
        let seen = products.seen.lock().unwrap().clone();
        let failure = status.failure_code;
        assert_eq!(
            seen.last(),
            Some(&Seen::Command { marked: true }),
            "{name}: {failure:?} {seen:?}"
        );
        let before = &seen[..seen.len() - 1];
        assert!(
            before.iter().all(|seen| matches!(
                seen,
                Seen::SignIn { marked: false } | Seen::Read { marked: false }
            )),
            "{name}: {seen:?}"
        );
        assert_eq!(
            before.contains(&Seen::SignIn { marked: false }),
            !AFTER_THE_MARK.contains(&name),
            "{name}: {seen:?}"
        );
        assert!(status.uncertain, "{name}: {failure:?}");

        // The mark saved who signed in, whenever somebody did before it.
        let (client, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        let record = sent_record::sent_record(&client, &products.namespace, run, &status.step)
            .await
            .expect("a record of the send");
        assert_eq!(
            record.get("caller").is_some(),
            !AFTER_THE_MARK.contains(&name),
            "{name}"
        );
        assert!(!record.to_string().contains(CALLER), "{name}");
    }
    assert_eq!(sent, 21, "the catalogue has {sent} such operations");
}

/// A run whose first step sends this command. `at_the_claim` changes the lease
/// as the worker takes it.
async fn before_a_command(operation: &str, at_the_claim: &str) -> (Arc<Store>, Uuid) {
    let database = std::env::var("COORDINATOR_TEST_DATABASE_URL").unwrap();
    let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
    let store = Arc::new(Store::connect(&database, &namespace).await.unwrap());
    store.migrate().await.unwrap();
    let (project, input) = project_that_sends(operation);
    let definition = Definition::load(project.path()).unwrap();
    let run = store
        .admit(
            &definition,
            input,
            "synthetic-producer",
            "case",
            "binding-a",
        )
        .await
        .unwrap();
    let (client, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    client
        .batch_execute(&format!(
            "CREATE FUNCTION {namespace}.at_the_claim() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN {at_the_claim} RETURN NEW; END $$; CREATE TRIGGER at_the_claim BEFORE UPDATE OF state ON {namespace}.jobs FOR EACH ROW WHEN (NEW.state='leased') EXECUTE FUNCTION {namespace}.at_the_claim();"
        ))
        .await
        .unwrap();
    (store, run)
}

/// The five seconds for the look-up and the sign-in count from the start of the
/// attempt. What came before them takes from them, so the call keeps its time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_time_to_sign_in_counts_from_the_start_of_the_attempt() {
    let (store, run) = before_a_command("external.command/v1", "").await;
    let adapters = Arc::new(SlowThenSilent::default());
    let worker = Worker::new(store.clone(), adapters.clone());
    assert!(worker.tick().await.unwrap());

    let lasted = adapters.prepared_for.lock().unwrap().expect("a look-up");
    assert!(
        lasted > Duration::from_secs(1) && lasted < Duration::from_millis(3_500),
        "{lasted:?}"
    );
    let status = store.status(run).await.unwrap();
    assert_eq!(status.state, "running");
    assert_eq!(status.failure_code.as_deref(), Some("external-unavailable"));
    assert!(!status.uncertain);
}

/// The database runs on another machine, and the clock of the worker is six
/// seconds ahead. The attempt still has its whole time.
#[tokio::test]
async fn a_worker_whose_clock_is_ahead_has_the_whole_attempt() {
    for operation in ["external.command/v1", "messaging.submit-message/v1"] {
        let (store, _) = before_a_command(
            operation,
            "NEW.attempt_started_at:=NEW.attempt_started_at-interval '6 seconds';",
        )
        .await;
        let adapters = Arc::new(SignsIn::default());
        let worker = Worker::new(store.clone(), adapters.clone());
        assert!(worker.tick().await.unwrap());
        assert_eq!(*adapters.sent.lock().unwrap(), 1, "{operation}");
    }
}

/// A worker whose clock is behind, or whose claim was slow, still stops at the
/// end of the attempt. The lease ends five seconds later, so the worker can
/// record the doubt while the step is its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attempt_ends_ten_seconds_after_its_claim_was_asked_for() {
    let ends = |name, at_the_claim| async move {
        let (store, run) = before_a_command("external.command/v1", at_the_claim).await;
        let adapters = Arc::new(SignsIn {
            silent: true,
            ..SignsIn::default()
        });
        let worker = Worker::new(store.clone(), adapters.clone());
        let asked = Instant::now();
        assert!(worker.tick().await.unwrap());
        let lasted = asked.elapsed();
        assert!(
            lasted > Duration::from_secs(9) && lasted < Duration::from_millis(11_500),
            "{name}: {lasted:?}"
        );
        assert_eq!(*adapters.sent.lock().unwrap(), 1, "{name}");
        let status = store.status(run).await.unwrap();
        assert_eq!(status.state, "attention", "{name}");
        assert_eq!(status.failure_code.as_deref(), Some("attempt-timeout"));
        assert!(status.uncertain, "{name}");
    };
    tokio::join!(
        ends(
            "six seconds behind",
            "NEW.attempt_started_at:=NEW.attempt_started_at+interval '6 seconds';"
        ),
        ends("a claim of four seconds", "PERFORM pg_sleep(4);"),
    );
}
