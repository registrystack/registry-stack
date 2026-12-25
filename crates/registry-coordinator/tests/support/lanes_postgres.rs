// SPDX-License-Identifier: Apache-2.0
//! The lanes over durable PostgreSQL: a service that hangs holds only its own
//! cases, and what a call did is recorded also when the packages in force
//! change while it runs.

use super::*;
use crate::{
    brake::{Asks, Reply},
    definition::{CompletionDefinition, Definition},
    protected_state::StateKeys,
    protocol::{AdapterSet, CallOutcome, CallRequest, CompletionObservation, Operation},
    runtime::ConnectionConfig,
    store::{StoreSecurity, ATTEMPT_TIMEOUT},
};
use async_trait::async_trait;
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_dispatch::postgres::{ClaimMaintenance, DispatchOutcome};
use registry_platform_metrics::ScrapeDeadline;
use serde_json::{json, Value};
use std::{sync::Mutex as StdMutex, time::Instant};
use tokio::sync::{Notify, Semaphore};
use tokio_postgres::NoTls;
use uuid::Uuid;

#[path = "sent_record.rs"]
mod sent_record;

const BINDING: &str = "lanes-binding";
/// One message over the connection `CONNECTION`.
const CALL: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: lanes-call, version: v1}
transforms:
  message:
    runtime: rhai
    source: functions.rhai
    entrypoint: message
    inputs: {input: {type: object}}
    output: {operationInput: submit-message}
operations:
  submit-message: {uses: messaging.submit-message/v1, connection: CONNECTION}
workflow:
  input: {type: object}
  deadlineSeconds: 3600
  start: call
  steps:
    call:
      type: call
      operation: submit-message
      input: {type: transform, transform: message, inputs: {input: {type: input}}}
      next: done
    done: {type: finish, outcome: done}
  outcomes: {done: {type: 'null'}}
"#;
/// Steps that call nobody.
const LOCAL: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: lanes-local, version: v1}
workflow:
  input:
    type: object
    additionalProperties: false
    required: [at, route]
    properties:
      at: {type: string, format: date-time}
      route: {type: string, enum: [go]}
  deadlineSeconds: 3600
  start: wait
  steps:
    wait: {type: wait-until, waitUntil: {type: input, path: /at}, next: route}
    route: {type: choose, choose: {type: input, path: /route}, cases: {go: done}}
    done: {type: finish, outcome: done}
  outcomes: {done: {type: 'null'}}
"#;
/// One gateway whose Transform works for most of what it may.
const HEAVY: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: lanes-heavy, version: v1}
transforms:
  heavy:
    runtime: rhai
    source: functions.rhai
    entrypoint: heavy
    inputs: {input: {type: object}}
    output: {type: string, enum: [go]}
workflow:
  input: {type: object}
  deadlineSeconds: 3600
  start: route
  steps:
    route:
      type: choose
      choose: {type: transform, transform: heavy, inputs: {input: {type: input}}}
      cases: {go: done}
    done: {type: finish, outcome: done}
  outcomes: {done: {type: 'null'}}
"#;
/// One reviewed Action, which is prepared before it is sent.
const ACTION: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: lanes-action, version: v1}
contracts:
  applications: {type: breg, source: applications.json}
transforms:
  action:
    runtime: rhai
    source: functions.rhai
    entrypoint: action
    inputs: {input: {type: object}}
    output: {operationInput: invoke-breg-action}
operations:
  invoke-breg-action:
    uses: breg.invoke-action/v1
    connection: register
    action: {contract: applications, id: request-information}
workflow:
  input: {type: object}
  deadlineSeconds: 3600
  start: call
  steps:
    call:
      type: call
      operation: invoke-breg-action
      input: {type: transform, transform: action, inputs: {input: {type: input}}}
      next: done
    done: {type: finish, outcome: done}
  outcomes: {done: {type: 'null'}}
"#;
/// One read whose author says what to do when the register is away.
const READ: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: lanes-read, version: v1}
transforms:
  record:
    runtime: rhai
    source: functions.rhai
    entrypoint: record
    inputs: {input: {type: object}}
    output: {operationInput: read-record}
operations:
  read-record: {uses: breg.read-record/v1, connection: tax}
workflow:
  input: {type: object}
  deadlineSeconds: 3600
  start: read
  steps:
    read:
      type: call
      operation: read-record
      input: {type: transform, transform: record, inputs: {input: {type: input}}}
      next: done
      onFailure: unavailable
    done: {type: finish, outcome: done}
    unavailable: {type: finish, outcome: unavailable}
  outcomes: {done: {type: 'null'}, unavailable: {type: 'null'}}
"#;
const FUNCTIONS: &str = r#"
fn message(args) { let input = args["input"]; #{ senderProfile: "reminders", to: #{ email: "applicant@example.invalid" }, content: #{ text: if "faulty" in input { "Faulty notice" } else { "Synthetic notice" } } } }
fn action(args) { #{input: #{applicationId: "00000000-0000-4000-8000-000000000001", reason: "Synthetic reason"}} }
fn record(args) { #{collection: "people", recordId: "synthetic"} }
fn heavy(args) { let count = 0; for turn in 0..TURNS { count += 1; } "go" }
"#;
/// One command to an outside service.
const COMMAND: &str = include_str!("../fixtures/external-command/workflow.yaml");
const COMMAND_FUNCTIONS: &str = include_str!("../fixtures/external-command/functions.rhai");
const REVIEW: &str = include_str!("../fixtures/review-wait/workflow.yaml");
const REVIEW_FUNCTIONS: &str = include_str!("../fixtures/review-wait/functions.rhai");

fn load(workflow: &str, functions: &str) -> Definition {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("workflow.yaml"), workflow).unwrap();
    if workflow.contains("functions.rhai") {
        std::fs::write(project.path().join("functions.rhai"), functions).unwrap();
    }
    if workflow.contains("applications.json") {
        std::fs::write(project.path().join("applications.json"), include_str!("../../../../products/coordinator/examples/governed-action-follow-up/generated/applications.contract.json")).unwrap();
    }
    Definition::load(project.path()).unwrap()
}

fn call(connection: &str) -> Definition {
    load(&CALL.replace("CONNECTION", connection), FUNCTIONS)
}

fn message() -> Value {
    json!({"id":"00000000-0000-4000-8000-000000000101","status":"queued","links":{"self":"/v1/messages/00000000-0000-4000-8000-000000000101","cancel":"/v1/messages/00000000-0000-4000-8000-000000000101/cancel"}})
}

fn review_request() -> Value {
    json!({
        "requestId": Uuid::new_v4(),
        "subject": {"source":"applications","type":"application",
            "id":"00000000-0000-4000-8000-000000000001",
            "version":"3","digest":format!("sha256:{}", "a".repeat(64))},
        "policy": {"id":"application-review","version":"1","digest":format!("sha256:{}", "b".repeat(64))},
        "submissionDigest": format!("sha256:{}", "c".repeat(64)),
    })
}

/// How a service answers. A connection without an entry answers at once.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Answer {
    After(Duration),
    Never,
    /// When the test lets it.
    Gate,
    Crash,
    /// Nothing was sent, because the service is away.
    Unavailable,
    /// The effect is unknown, and the step is held for a person.
    Doubt,
    /// The effect is unknown, and the same command goes again.
    Lost,
    /// A clear no.
    Refusal,
    /// The service answers, but it cannot work on a faulty message.
    ByContent,
}

/// Every service behind the worker, with how many calls each one had at once.
struct Services {
    answers: StdMutex<BTreeMap<&'static str, Answer>>,
    running: StdMutex<BTreeMap<String, usize>>,
    peaks: StdMutex<BTreeMap<String, usize>>,
    peak: AtomicPeak,
    calls: StdMutex<Vec<(String, Operation)>>,
    entered: Notify,
    gate: Semaphore,
    /// Run between the first check of a prepared call and its last one.
    while_preparing: StdMutex<Option<(String, String)>>,
}

type AtomicPeak = std::sync::atomic::AtomicUsize;

impl Services {
    fn new(answers: &[(&'static str, Answer)]) -> Arc<Self> {
        Arc::new(Self {
            answers: StdMutex::new(answers.iter().copied().collect()),
            running: StdMutex::default(),
            peaks: StdMutex::default(),
            peak: AtomicPeak::new(0),
            calls: StdMutex::default(),
            entered: Notify::new(),
            gate: Semaphore::new(0),
            while_preparing: StdMutex::default(),
        })
    }

    fn running(&self, connection: &str) -> usize {
        self.running
            .lock()
            .unwrap()
            .get(connection)
            .copied()
            .unwrap_or_default()
    }

    fn peak(&self, connection: &str) -> usize {
        self.peaks
            .lock()
            .unwrap()
            .get(connection)
            .copied()
            .unwrap_or_default()
    }

    fn calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    fn calls_to(&self, connection: &str) -> usize {
        let calls = self.calls.lock().unwrap();
        calls.iter().filter(|(name, _)| name == connection).count()
    }

    fn answer(&self, connection: &'static str, answer: Answer) {
        self.answers.lock().unwrap().insert(connection, answer);
    }
}

/// Counts a call until it ends or is given up.
struct Running<'a>(&'a Services, String);

impl<'a> Running<'a> {
    fn new(services: &'a Services, connection: &str) -> Self {
        let mut running = services.running.lock().unwrap();
        let count = running.entry(connection.to_owned()).or_default();
        *count += 1;
        let mut peaks = services.peaks.lock().unwrap();
        let peak = peaks.entry(connection.to_owned()).or_default();
        *peak = (*peak).max(*count);
        services
            .peak
            .fetch_max(running.values().sum(), std::sync::atomic::Ordering::SeqCst);
        Self(services, connection.to_owned())
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        *self.0.running.lock().unwrap().get_mut(&self.1).unwrap() -= 1;
    }
}

#[async_trait]
impl AdapterSet for Services {
    fn binding_digest(&self) -> &str {
        BINDING
    }

    async fn prepare(
        &self,
        request: &CallRequest,
    ) -> std::result::Result<Option<Vec<u8>>, CallOutcome> {
        if request.operation != Operation::InvokeBregAction {
            return Ok(None);
        }
        let change = self.while_preparing.lock().unwrap().take();
        if let Some((url, change)) = change {
            execute(&url, &change).await;
        }
        Ok(Some(b"synthetic-prepared-action".to_vec()))
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        let connection = request.connection.as_str();
        self.calls
            .lock()
            .unwrap()
            .push((connection.to_owned(), request.operation));
        let _running = Running::new(self, connection);
        self.entered.notify_one();
        let answer = self.answers.lock().unwrap().get(connection).copied();
        match answer {
            None => {}
            Some(Answer::After(delay)) => tokio::time::sleep(delay).await,
            Some(Answer::Never) => std::future::pending().await,
            Some(Answer::Gate) => self.gate.acquire().await.unwrap().forget(),
            Some(Answer::Crash) => panic!("synthetic crash of one lane"),
            Some(Answer::Unavailable) => {
                return CallOutcome::Retryable {
                    code: "transport-unavailable".into(),
                    retry_after: None,
                }
            }
            Some(Answer::Doubt) => {
                return CallOutcome::Uncertain {
                    code: "transport-uncertain".into(),
                }
            }
            Some(Answer::Lost) => {
                return CallOutcome::UncertainRetryable {
                    code: "transport-uncertain".into(),
                    retry_after: None,
                }
            }
            Some(Answer::ByContent) if request.input["content"]["text"] == "Faulty notice" => {
                return CallOutcome::Uncertain {
                    code: "external-uncertain".into(),
                }
            }
            Some(Answer::ByContent) => {}
            Some(Answer::Refusal) => {
                return CallOutcome::Refused {
                    code: "product-refused".into(),
                }
            }
        }
        CallOutcome::Success(match request.operation {
            Operation::SubmitReviewRequest => review_request(),
            Operation::ExternalCommand => json!({"status": 201, "body": {"billId": "bill-001"}}),
            Operation::InvokeBregAction => {
                json!({"action":"request-information","applicationId":"00000000-0000-4000-8000-000000000101","results":{"application":{"recordType":"application","recordId":"00000000-0000-4000-8000-000000000001","revision":2}}})
            }
            _ => message(),
        })
    }

    async fn call_prepared(&self, request: &CallRequest, _: Option<&[u8]>) -> CallOutcome {
        self.call(request).await
    }

    async fn observe_completion(
        &self,
        _: &CallRequest,
        _: &Value,
        _: &CompletionDefinition,
    ) -> CompletionObservation {
        CompletionObservation::Pending { retry_after: None }
    }
}

async fn connect(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await.unwrap();
    tokio::spawn(connection);
    client
}

async fn execute(url: &str, sql: &str) {
    connect(url).await.batch_execute(sql).await.unwrap();
}

async fn open(url: &str, namespace: &str, pool: usize) -> Store {
    let security = StoreSecurity {
        database_id: namespace.to_owned(),
        keys: StateKeys::new(1, BTreeMap::from([(1, [0x11; 32])]), [0x22; 32]).unwrap(),
        audit: AuditWriter::from_line_sink(
            Box::new(std::io::sink()),
            registry_platform_config::Posture::Production,
        ),
        audit_profile: AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(vec![
            0x33;
            32
        ]))
        .unwrap(),
    };
    Store::open_config(url.parse().unwrap(), namespace, security, None, pool)
        .await
        .unwrap()
}

struct Rig {
    url: String,
    namespace: String,
    pool: usize,
    client: tokio_postgres::Client,
    store: Arc<Store>,
    services: Arc<Services>,
}

/// The digest of the packages that the store of a [`Rig`] serves.
const FLOWS: &str = "original-flows";
/// The mark of the connection settings that it serves with.
const SETTINGS: &str = "original-settings";

impl Rig {
    async fn new(services: Arc<Services>) -> Self {
        Self::with_pool(10, services).await
    }

    async fn with_pool(pool: usize, services: Arc<Services>) -> Self {
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("COORDINATOR_TEST_DATABASE_URL must name a disposable PostgreSQL database");
        let namespace = format!("coordinator_lanes_{}", Uuid::new_v4().simple());
        let store = open(&url, &namespace, pool).await;
        store.migrate().await.unwrap();
        let rig = Self {
            client: connect(&url).await,
            url,
            pool,
            store: Arc::new(
                store
                    .with_workflows_digest(FLOWS.into())
                    .with_settings(SETTINGS.into()),
            ),
            namespace,
            services,
        };
        rig.sql(&rig.activation(FLOWS)).await;
        rig.sql(&rig.settings(SETTINGS)).await;
        rig
    }

    /// Two products with four lanes each and three outside services with two.
    fn lanes(&self) -> Arc<Lanes> {
        self.lanes_with(&[
            ("casework", 4, false),
            ("register", 4, false),
            ("tax", 2, true),
            ("land", 2, true),
            ("office", 2, true),
        ])
    }

    fn lanes_with(&self, shares: &[(&str, usize, bool)]) -> Arc<Lanes> {
        self.lanes_that_pause(shares, PAUSES)
    }

    fn lanes_that_pause(
        &self,
        shares: &[(&str, usize, bool)],
        pauses: &'static [Duration],
    ) -> Arc<Lanes> {
        let shares = shares
            .iter()
            .map(|(name, maximum, outside)| {
                let share = Share {
                    maximum: *maximum,
                    outside: *outside,
                };
                ((*name).to_owned(), share)
            })
            .collect();
        let mut plan = LanePlan::with(self.pool, shares);
        plan.pauses = pauses;
        let lanes = Lanes::new(self.worker(), self.store.clone(), plan);
        Arc::new(lanes.unwrap())
    }

    fn worker(&self) -> Worker {
        Worker::new(self.store.clone(), self.services.clone())
    }

    async fn admit(&self, definition: &Definition, input: Value) -> Uuid {
        self.store
            .admit(
                definition,
                input,
                "synthetic-producer",
                &Uuid::new_v4().to_string(),
                BINDING,
            )
            .await
            .unwrap()
    }

    async fn call(&self, definition: &Definition) -> Uuid {
        self.admit(definition, json!({})).await
    }

    async fn local(&self) -> Uuid {
        self.admit(
            &load(LOCAL, ""),
            json!({"at":"2026-01-01T00:00:00Z","route":"go"}),
        )
        .await
    }

    async fn sql(&self, sql: &str) {
        self.client
            .batch_execute(&sql.replace("{schema}", &self.namespace))
            .await
            .unwrap();
    }

    fn activation(&self, digest: &str) -> String {
        format!(
            "UPDATE {}.control SET active_flows_digest='{digest}' WHERE id",
            self.namespace
        )
    }

    fn settings(&self, mark: &str) -> String {
        format!(
            "UPDATE {}.control SET active_settings='{mark}' WHERE id",
            self.namespace
        )
    }

    /// The process that starts after the packages in force have changed.
    async fn next_process(&self, digest: &str) -> Self {
        let store = open(&self.url, &self.namespace, self.pool).await;
        Self {
            url: self.url.clone(),
            namespace: self.namespace.clone(),
            pool: self.pool,
            client: connect(&self.url).await,
            store: Arc::new(store.with_workflows_digest(digest.into())),
            services: self.services.clone(),
        }
    }

    async fn state(&self, run: Uuid) -> String {
        self.store.status(run).await.unwrap().state
    }

    async fn ended(&self, runs: &[Uuid]) {
        until("the cases end", || async {
            for run in runs {
                if self.state(*run).await != "finished" {
                    return false;
                }
            }
            true
        })
        .await;
        // A step without a connection would be sent one at a time.
        let unnamed: i64 = self
            .client
            .query_one(
                &format!(
                    "SELECT count(*) FROM {}.jobs WHERE run_id=ANY($1) AND connection IS NULL",
                    self.namespace
                ),
                &[&runs],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(unnamed, 0, "every step records its connection");
    }

    /// Make each save of a next step fail, or let it through again.
    async fn refuse_next_steps(&self, refuse: bool) {
        self.sql(if refuse {
            "CREATE FUNCTION {schema}.refuse_next() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'synthetic fault'; END $$;
             CREATE TRIGGER refuse_next BEFORE INSERT ON {schema}.jobs FOR EACH ROW
             EXECUTE FUNCTION {schema}.refuse_next()"
        } else {
            "DROP TRIGGER refuse_next ON {schema}.jobs"
        })
        .await;
    }

    /// How many steps fulfil the condition.
    async fn jobs(&self, condition: &str) -> usize {
        let query = format!(
            "SELECT count(*) FROM {}.jobs WHERE {condition}",
            self.namespace
        );
        let count: i64 = self.client.query_one(&query, &[]).await.unwrap().get(0);
        usize::try_from(count).unwrap()
    }

    /// The loop with a service that has failed until its connection is paused,
    /// and nothing of it is out. The pause lasts longer than a test.
    async fn paused(&self, connection: &'static str, shares: &[(&str, usize, bool)]) -> Loop {
        let earlier = self.services.calls_to(connection);
        self.services.answer(connection, Answer::Doubt);
        let definition = call(connection);
        for _ in 0..8 {
            self.call(&definition).await;
        }
        let running = Loop::start(&self.lanes_with(shares));
        until("the service has failed three times", || async {
            self.services.calls_to(connection) >= earlier + 3
        })
        .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let failed = self.services.calls_to(connection) - earlier;
        let places = shares.iter().find(|share| share.0 == connection).unwrap().1;
        assert!(
            (3..3 + places).contains(&failed),
            "three failures and what was out beside them, not {failed}"
        );
        running
    }

    /// State, attempt, mark, failure code and connection of one step.
    async fn job(&self, run: Uuid, step: &str) -> (String, i16, bool, Option<String>) {
        let row = self
            .client
            .query_one(
                &format!(
                    "SELECT state,attempt,uncertain,failure_code FROM {}.jobs WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2), row.get(3))
    }

    async fn lapse(&self) {
        self.sql(
            "UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',
                lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'",
        )
        .await;
    }

    /// A step that a worker lapsed waits before its next attempt.
    async fn due_now(&self) {
        self.sql(
            "UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'",
        )
        .await;
    }

    async fn lease(&self, dispatchers: &LaneDispatchers, step: &str) -> LeasedJob<Job> {
        let claimed = dispatchers
            .claim(ClaimMaintenance::Run, Vec::new())
            .await
            .unwrap();
        let Claim::Leased(job) = claimed else {
            panic!("{step} is due")
        };
        assert_eq!(job.key.part(), step);
        job
    }
}

async fn until<F: Future<Output = bool>>(what: &str, mut done: impl FnMut() -> F) {
    let begun = Instant::now();
    while !done().await {
        assert!(begun.elapsed() < Duration::from_secs(30), "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The loop of the service, without its deployment check. It stops with the
/// value, and the lanes with it.
struct Loop {
    task: tokio::task::JoinHandle<()>,
}

impl Loop {
    fn start(lanes: &Arc<Lanes>) -> Self {
        let lanes = lanes.clone();
        Self {
            task: tokio::spawn(async move {
                let pause = Duration::from_millis(10);
                loop {
                    let worked = lanes.tick(pause, std::future::pending()).await;
                    if !matches!(worked, Ok(true)) {
                        tokio::time::sleep(pause).await;
                    }
                }
            }),
        }
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn a_service_that_never_answers_holds_only_its_own_cases() {
    let services = Services::new(&[("tax", Answer::Never)]);
    let rig = Rig::new(services.clone()).await;
    let (tax, casework) = (call("tax"), call("casework"));
    for _ in 0..5 {
        rig.call(&tax).await;
    }
    let mut others = Vec::new();
    for _ in 0..3 {
        others.push(rig.call(&casework).await);
    }
    let lanes = rig.lanes();
    let _loop = Loop::start(&lanes);
    rig.ended(&others).await;
    assert_eq!(services.running("tax"), 2, "its two lanes, and no more");
}

#[tokio::test]
async fn a_step_that_calls_nobody_goes_on_beside_every_busy_call() {
    let services = Services::new(&[("casework", Answer::Never), ("register", Answer::Never)]);
    let rig = Rig::new(services.clone()).await;
    for connection in ["casework", "register"] {
        let definition = call(connection);
        for _ in 0..5 {
            rig.call(&definition).await;
        }
    }
    let lanes = rig.lanes();
    let _loop = Loop::start(&lanes);
    until("seven calls are running", || async {
        services.running("casework") + services.running("register") == 7
    })
    .await;
    let timer = rig.local().await;
    rig.ended(&[timer]).await;
    assert_eq!(
        services.running("casework") + services.running("register"),
        7
    );
}

/// The limit that the pages name: two products that hang can fill all places
/// for calls, and a third product then waits. Steps that call nobody go on.
#[tokio::test]
async fn two_hanging_products_can_hold_up_a_third() {
    let services = Services::new(&[("casework", Answer::Gate), ("register", Answer::Gate)]);
    let rig = Rig::new(services.clone()).await;
    for connection in ["casework", "register"] {
        let definition = call(connection);
        for _ in 0..4 {
            rig.call(&definition).await;
        }
    }
    let lanes = rig.lanes_with(&[
        ("casework", 4, false),
        ("register", 4, false),
        ("booking", 4, false),
    ]);
    let _loop = Loop::start(&lanes);
    let hanging = || services.running("casework") + services.running("register");
    until("seven calls are running", || async { hanging() == 7 }).await;
    let third = rig.call(&call("booking")).await;
    let timer = rig.local().await;
    rig.ended(&[timer]).await;
    assert_eq!(rig.job(third, "call").await.0, "pending");
    services.gate.add_permits(8);
    rig.ended(&[third]).await;
}

#[tokio::test]
async fn hanging_outside_services_leave_lanes_for_the_products() {
    for (pool, outside) in [(10, 5), (5, 1)] {
        let hang = [
            ("tax", Answer::Never),
            ("land", Answer::Never),
            ("office", Answer::Never),
        ];
        let services = Services::new(&hang);
        let rig = Rig::with_pool(pool, services.clone()).await;
        for (connection, _) in hang {
            let definition = call(connection);
            for _ in 0..2 {
                rig.call(&definition).await;
            }
        }
        let running = || {
            hang.iter()
                .map(|(connection, _)| services.running(connection))
                .sum::<usize>()
        };
        let lanes = rig.lanes();
        let _loop = Loop::start(&lanes);
        until("the outside lanes are busy", || async {
            running() == outside
        })
        .await;
        let product = rig.call(&call("casework")).await;
        rig.ended(&[product]).await;
        assert_eq!(running(), outside, "pool {pool}");
    }
}

#[tokio::test]
async fn many_due_steps_never_exceed_their_lanes() {
    for (maximum, cases) in [(4, 50), (1, 12)] {
        let services = Services::new(&[("casework", Answer::Gate)]);
        let rig = Rig::new(services.clone()).await;
        let definition = call("casework");
        let mut runs = Vec::new();
        for _ in 0..cases {
            runs.push(rig.call(&definition).await);
        }
        let lanes = rig.lanes_with(&[("casework", maximum, false)]);
        let _loop = Loop::start(&lanes);
        // The first calls wait for each other, so the machine needs no speed.
        until("every lane of the service is busy", || async {
            services.running("casework") == maximum
        })
        .await;
        services.answer("casework", Answer::After(Duration::from_millis(20)));
        services.gate.add_permits(maximum);
        let mut left = cases;
        while left > 0 {
            // A run has one step at a time, however many lanes there are.
            let row = rig
                .client
                .query_one(
                    &format!(
                        "SELECT count(DISTINCT run_id),count(*) FROM {}.jobs WHERE state IN ('pending','leased')",
                        rig.namespace
                    ),
                    &[],
                )
                .await
                .unwrap();
            let (waiting, steps): (i64, i64) = (row.get(0), row.get(1));
            assert_eq!(waiting, steps);
            left = usize::try_from(waiting).unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        rig.ended(&runs).await;
        assert_eq!(services.peak("casework"), maximum);
        assert_eq!(services.calls(), cases, "each case sent its call once");
    }
}

/// A row that this version did not write is worked on too, one at a time.
#[tokio::test]
async fn a_step_without_a_recorded_connection_stops_nothing() {
    let services = Services::new(&[("tax", Answer::Never)]);
    let rig = Rig::new(services.clone()).await;
    let tax = call("tax");
    for _ in 0..3 {
        rig.call(&tax).await;
    }
    rig.sql("UPDATE {schema}.jobs SET connection=NULL").await;
    let other = rig.call(&call("casework")).await;
    let lanes = rig.lanes();
    let _loop = Loop::start(&lanes);
    rig.ended(&[other]).await;
    assert_eq!(services.running("tax"), 1);
}

#[tokio::test]
async fn the_smallest_pool_still_ends_its_cases() {
    let services = Services::new(&[("casework", Answer::After(Duration::from_millis(10)))]);
    let rig = Rig::with_pool(2, services.clone()).await;
    let definition = call("casework");
    let mut runs = vec![rig.local().await];
    for _ in 0..6 {
        runs.push(rig.call(&definition).await);
    }
    let lanes = rig.lanes();
    let _loop = Loop::start(&lanes);
    rig.ended(&runs).await;
    assert_eq!(services.peak("casework"), 1);
}

#[tokio::test]
async fn a_crash_in_one_lane_leaves_the_others_alone() {
    let services = Services::new(&[
        ("land", Answer::Crash),
        ("casework", Answer::After(Duration::from_millis(50))),
    ]);
    let rig = Rig::new(services.clone()).await;
    let crashed = rig.call(&call("land")).await;
    let casework = call("casework");
    let mut others = Vec::new();
    for _ in 0..4 {
        others.push(rig.call(&casework).await);
    }
    let lanes = rig.lanes();
    let _loop = Loop::start(&lanes);
    rig.ended(&others).await;
    assert_eq!(rig.job(crashed, "call").await.0, "leased");
    let metrics = rig.store.metrics().render(None, None, None);
    assert!(metrics.contains("coordinator_step_attempts_total{outcome=\"crashed\"} 1\n"));
    // The lane is free again, and the lapse is decided as after a kill.
    rig.lapse().await;
    until("the lapse is recovered", || async {
        rig.job(crashed, "call").await.0 == "unknown"
    })
    .await;
}

/// `apply` commits while the call is at the service: the answer counts, and
/// nobody has to look at the case.
#[tokio::test]
async fn an_answer_is_recorded_after_the_packages_in_force_changed() {
    let services = Services::new(&[("tax", Answer::Gate)]);
    let rig = Rig::new(services.clone()).await;
    let run = rig.call(&call("tax")).await;
    let lanes = rig.lanes();
    assert!(lanes
        .tick(Duration::ZERO, std::future::pending())
        .await
        .unwrap());
    services.entered.notified().await;
    rig.sql(&rig.activation("changed-flows")).await;
    services.gate.add_permits(1);
    lanes.drain().await;
    assert_eq!(
        rig.job(run, "call").await,
        ("delivered".into(), 1, false, None)
    );
    // Nothing starts under the packages that are no longer in force.
    lanes
        .tick(Duration::ZERO, std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(rig.job(run, "done").await.0, "pending");
    let next = rig.next_process("changed-flows").await;
    let lanes = next.lanes();
    let _loop = Loop::start(&lanes);
    next.ended(&[run]).await;
    assert_eq!(services.calls(), 1);
}

/// The same with other connection settings: they are treated as the packages
/// are, by the save of an answer and by the next claim.
#[tokio::test]
async fn an_answer_is_recorded_after_other_settings_were_applied() {
    let services = Services::new(&[("tax", Answer::Gate)]);
    let rig = Rig::new(services.clone()).await;
    let run = rig.call(&call("tax")).await;
    let lanes = rig.lanes();
    assert!(lanes
        .tick(Duration::ZERO, std::future::pending())
        .await
        .unwrap());
    services.entered.notified().await;
    rig.sql(&rig.settings("other-settings")).await;
    services.gate.add_permits(1);
    lanes.drain().await;
    assert_eq!(
        rig.job(run, "call").await,
        ("delivered".into(), 1, false, None)
    );
    lanes
        .tick(Duration::ZERO, std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(rig.job(run, "done").await.0, "pending");
    assert_eq!(services.calls(), 1);
}

/// A step that sent nothing is not recorded by a process whose packages are no
/// longer in force. The next process does it again.
#[tokio::test]
async fn a_step_that_called_nobody_is_not_recorded_after_the_change() {
    let rig = Rig::new(Services::new(&[])).await;
    let run = rig.local().await;
    let mut process = rig.next_process(FLOWS).await;
    for (index, step) in ["wait", "route", "done"].into_iter().enumerate() {
        let dispatchers = process.store.lane_dispatchers().unwrap();
        let job = process.lease(&dispatchers, step).await;
        let sent = process.worker().send(&job).await.unwrap();
        let digest = format!("changed-flows-{index}");
        rig.sql(&rig.activation(&digest)).await;
        assert_eq!(
            dispatchers.finish(&job, sent).await,
            Err(FinishError::Refused),
            "{step}"
        );
        assert_eq!(rig.job(run, step).await, ("leased".into(), 1, false, None));
        rig.lapse().await;
        process = rig.next_process(&digest).await;
        let dispatchers = process.store.lane_dispatchers().unwrap();
        assert!(matches!(
            dispatchers.claim(ClaimMaintenance::Run, Vec::new()).await,
            Ok(Claim::Idle)
        ));
        rig.due_now().await;
        let job = process.lease(&dispatchers, step).await;
        let sent = process.worker().send(&job).await.unwrap();
        assert_eq!(
            dispatchers.finish(&job, sent).await,
            Ok(DispatchOutcome::Delivered),
            "{step}"
        );
    }
    assert_eq!(process.state(run).await, "finished");
}

/// Only the packages in force may change under a running call. Another
/// database, schema or set of keys still refuses the outcome.
#[tokio::test]
async fn an_answer_is_not_recorded_in_a_database_with_another_identity() {
    for (change, back) in [
        (
            "ALTER TABLE {schema}.control DROP CONSTRAINT control_schema_version_check;
             UPDATE {schema}.control SET schema_version=schema_version+1",
            "UPDATE {schema}.control SET schema_version=schema_version-1",
        ),
        (
            "UPDATE {schema}.control SET admission_key_commitment='x'||admission_key_commitment",
            "UPDATE {schema}.control SET admission_key_commitment=substr(admission_key_commitment,2)",
        ),
        (
            "CREATE TABLE {schema}.kept AS SELECT state_key_commitments AS value FROM {schema}.control;
             UPDATE {schema}.control SET state_key_commitments='{}'",
            "UPDATE {schema}.control SET state_key_commitments=(SELECT value FROM {schema}.kept)",
        ),
        (
            "UPDATE {schema}.control SET database_id='x'||database_id",
            "UPDATE {schema}.control SET database_id=substr(database_id,2)",
        ),
    ] {
        let rig = Rig::new(Services::new(&[])).await;
        let run = rig.call(&call("casework")).await;
        let dispatchers = rig.store.lane_dispatchers().unwrap();
        let job = rig.lease(&dispatchers, "call").await;
        let sent = rig.worker().send(&job).await.unwrap();
        rig.sql(&rig.activation("changed-flows")).await;
        rig.sql(change).await;
        assert_eq!(
            dispatchers.finish(&job, sent.clone()).await,
            Err(FinishError::Refused),
            "{change}"
        );
        assert_eq!(rig.job(run, "call").await.0, "leased", "{change}");
        rig.sql(back).await;
        assert_eq!(
            dispatchers.finish(&job, sent).await,
            Ok(DispatchOutcome::Delivered),
            "{change}"
        );
    }
}

/// A review request that waits for its answer.
async fn waiting(rig: &Rig) -> Uuid {
    let run = rig
        .admit(
            &load(REVIEW, REVIEW_FUNCTIONS),
            json!({"applicationId":"00000000-0000-4000-8000-000000000001","applicationVersion":"3",
                "applicationDigest":format!("sha256:{}", "a".repeat(64)),
                "email":"applicant@example.invalid"}),
        )
        .await;
    let dispatchers = rig.store.lane_dispatchers().unwrap();
    let job = rig.lease(&dispatchers, "submit-review").await;
    let sent = rig.worker().send(&job).await.unwrap();
    dispatchers.finish(&job, sent).await.unwrap();
    run
}

/// Between the claim and the send, a hold, a restore review or other packages
/// say nothing about the step. Nothing is sent and nothing is recorded.
#[tokio::test]
async fn a_change_between_the_claim_and_the_send_records_nothing() {
    for change in [
        "UPDATE {schema}.control SET restore_hold=true",
        "UPDATE {schema}.runs SET restore_review_required=true",
        "UPDATE {schema}.control SET active_flows_digest='changed-flows'",
        "UPDATE {schema}.control SET active_settings='other-settings'",
    ] {
        for kind in ["command", "action", "prepared action", "wait"] {
            let services = Services::new(&[]);
            let rig = Rig::new(services.clone()).await;
            let (run, step) = match kind {
                "command" => (rig.call(&call("casework")).await, "call"),
                "wait" => (waiting(&rig).await, "await-review"),
                _ => (rig.call(&load(ACTION, FUNCTIONS)).await, "call"),
            };
            let calls = services.calls();
            let dispatchers = rig.store.lane_dispatchers().unwrap();
            let job = rig.lease(&dispatchers, step).await;
            if kind == "prepared action" {
                *services.while_preparing.lock().unwrap() =
                    Some((rig.url.clone(), change.replace("{schema}", &rig.namespace)));
            } else {
                rig.sql(change).await;
            }
            assert!(rig.worker().send(&job).await.is_err(), "{kind}: {change}");
            assert_eq!(
                rig.job(run, step).await,
                ("leased".into(), 1, false, None),
                "{kind}: {change}"
            );
            assert_eq!(services.calls(), calls, "{kind}: {change}");
            // `status` shows a run under review as one that needs a person.
            let stored: String = rig
                .client
                .query_one(
                    &format!("SELECT state FROM {}.runs WHERE run_id=$1", rig.namespace),
                    &[&run],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(stored, "running", "{kind}: {change}");
        }
    }
}

/// `apply` can commit between the two reads of the packages and settings in
/// force that the last check before a send makes. The command is not marked and
/// not in doubt, and the next process sends it, once. The claim itself was the
/// first of its attempts.
#[tokio::test]
async fn packages_that_change_inside_the_last_check_leave_the_call_to_the_next_process() {
    type Change = fn(&Rig) -> String;
    let changes: [(Change, &str, &str); 2] = [
        (
            |rig| rig.activation("changed-flows"),
            "changed-flows",
            SETTINGS,
        ),
        (
            |rig| rig.settings("other-settings"),
            FLOWS,
            "other-settings",
        ),
    ];
    for (change, flows, settings) in changes {
        let services = Services::new(&[]);
        let rig = Rig::new(services.clone()).await;
        let change = change(&rig);
        let run = rig.call(&call("casework")).await;
        let dispatchers = rig.store.lane_dispatchers().unwrap();
        let job = rig.lease(&dispatchers, "call").await;
        // The first read takes no lock and sees the old ones. The second one
        // waits here for the row, and then sees the new ones.
        let mut apply = connect(&rig.url).await;
        let transaction = apply.transaction().await.unwrap();
        transaction.batch_execute(&change).await.unwrap();
        let worker = rig.worker();
        let sending = tokio::spawn(async move { worker.send(&job).await.is_err() });
        let waits = format!(
            "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%{}.control%'",
            rig.namespace
        );
        until("the second read waits", || async {
            rig.client
                .query_one(&waits, &[])
                .await
                .unwrap()
                .get::<_, i64>(0)
                == 1
        })
        .await;
        transaction.commit().await.unwrap();
        assert!(sending.await.unwrap());
        assert_eq!(
            rig.job(run, "call").await,
            ("leased".into(), 1, false, None)
        );
        assert_eq!(services.calls(), 0);
        assert_eq!(rig.jobs("step='call' AND sent IS NULL").await, 1);

        rig.lapse().await;
        let mut next = rig.next_process(flows).await;
        next.store = Arc::new((*next.store).clone().with_settings(settings.into()));
        let lanes = next.lanes();
        let _loop = Loop::start(&lanes);
        next.ended(&[run]).await;
        assert_eq!(services.calls(), 1);
        assert_eq!(rig.job(run, "call").await.1, 2);
    }
}

#[tokio::test]
async fn a_lane_whose_lease_was_recovered_records_nothing() {
    let services = Services::new(&[("tax", Answer::Gate)]);
    let rig = Rig::new(services.clone()).await;
    let run = rig.call(&call("tax")).await;
    let lanes = rig.lanes();
    assert!(lanes
        .tick(Duration::ZERO, std::future::pending())
        .await
        .unwrap());
    services.entered.notified().await;
    rig.lapse().await;
    let other = rig.store.lane_dispatchers().unwrap();
    assert!(matches!(
        other.claim(ClaimMaintenance::Run, Vec::new()).await,
        Ok(Claim::Idle)
    ));
    let recovered = rig.job(run, "call").await;
    assert_eq!((recovered.0.as_str(), recovered.2), ("unknown", true));
    services.gate.add_permits(1);
    lanes.drain().await;
    assert_eq!(rig.job(run, "call").await, recovered);
    // It is no fault of the store either.
    assert!(!lanes
        .tick(Duration::ZERO, std::future::pending())
        .await
        .unwrap());
}

/// The step after a call is saved with its answer. A save that is repeated must
/// name the lost lease, and not fail on the next step that stands there already:
/// a lane would repeat it for ever.
#[tokio::test]
async fn a_save_repeated_after_the_next_step_exists_names_the_lost_lease() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let run = rig.call(&call("casework")).await;
    let dispatchers = rig.store.lane_dispatchers().unwrap();
    let job = rig.lease(&dispatchers, "call").await;
    let sent = rig.worker().send(&job).await.unwrap();
    dispatchers.finish(&job, sent.clone()).await.unwrap();
    let next = rig.job(run, "done").await;
    assert_eq!(
        dispatchers.finish(&job, sent).await.err(),
        Some(FinishError::FenceLost)
    );
    assert_eq!(rig.job(run, "done").await, next);
}

/// The same after another worker took the lapsed step and went on.
#[tokio::test]
async fn a_save_after_another_attempt_went_on_names_the_lost_lease() {
    let rig = Rig::new(Services::new(&[])).await;
    // A choice calls nobody, so it goes on by itself after a lapse.
    let run = rig.local().await;
    let dispatchers = rig.store.lane_dispatchers().unwrap();
    let wait = rig.lease(&dispatchers, "wait").await;
    let sent = rig.worker().send(&wait).await.unwrap();
    dispatchers.finish(&wait, sent).await.unwrap();
    rig.due_now().await;
    let old = rig.lease(&dispatchers, "route").await;
    let sent = rig.worker().send(&old).await.unwrap();
    rig.lapse().await;
    assert!(matches!(
        dispatchers.claim(ClaimMaintenance::Run, Vec::new()).await,
        Ok(Claim::Idle)
    ));
    rig.due_now().await;
    let again = rig.lease(&dispatchers, "route").await;
    assert_ne!(again.lease_token, old.lease_token);
    let answer = rig.worker().send(&again).await.unwrap();
    dispatchers.finish(&again, answer).await.unwrap();
    assert_eq!(rig.job(run, "route").await.0, "delivered");
    assert_eq!(
        dispatchers.finish(&old, sent).await.err(),
        Some(FinishError::FenceLost)
    );
}

/// A save that can never succeed ends with the recovery of its lease.
#[tokio::test]
async fn a_lane_whose_save_always_fails_ends_after_its_lease_was_recovered() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let run = rig.call(&call("casework")).await;
    let lanes = rig.lanes();
    rig.refuse_next_steps(true).await;
    assert!(lanes
        .tick(Duration::ZERO, std::future::pending())
        .await
        .unwrap());
    services.entered.notified().await;
    let mut drained = std::pin::pin!(lanes.drain());
    assert!(
        tokio::time::timeout(3 * RECORD_AGAIN, &mut drained)
            .await
            .is_err(),
        "the lane keeps the answer while its lease is not recovered"
    );
    rig.lapse().await;
    let other = rig.store.lane_dispatchers().unwrap();
    // The recovery passes over the row while the lane tries to save it.
    until("the lapse is recovered", || async {
        assert!(matches!(
            other.claim(ClaimMaintenance::Run, Vec::new()).await,
            Ok(Claim::Idle)
        ));
        rig.job(run, "call").await.0 == "unknown"
    })
    .await;
    tokio::time::timeout(Duration::from_secs(10), drained)
        .await
        .expect("the lane ends although its save still fails");
    rig.refuse_next_steps(false).await;
    assert_eq!(rig.job(run, "call").await.0, "unknown");
    assert_eq!(services.calls(), 1);
}

#[tokio::test]
async fn an_outcome_that_could_not_be_recorded_once_is_recorded_again() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let run = rig.call(&call("casework")).await;
    // The sequence keeps its count when the refused transaction rolls back.
    rig.sql(
        "CREATE SEQUENCE {schema}.saves;
         CREATE FUNCTION {schema}.refuse_first() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN IF nextval('{schema}.saves')=1 THEN RAISE EXCEPTION 'synthetic fault'; END IF; RETURN NEW; END $$;
         CREATE TRIGGER refuse_first BEFORE UPDATE ON {schema}.jobs FOR EACH ROW
         WHEN (OLD.state='leased' AND NEW.state='delivered') EXECUTE FUNCTION {schema}.refuse_first()",
    )
    .await;
    let lanes = rig.lanes();
    let _loop = Loop::start(&lanes);
    rig.ended(&[run]).await;
    assert_eq!(services.calls(), 1, "the call is not sent again");
    assert_eq!(rig.job(run, "call").await.1, 1);
}

/// A review whose office is reminded after seven days, and an input for it.
fn reviews_with_a_reminder() -> (Definition, Value) {
    let mut frozen: Value =
        serde_json::from_str(&load(REVIEW, REVIEW_FUNCTIONS).snapshot().unwrap()).unwrap();
    let unused = "cancel-review-request";
    let identities = frozen["operationIdentities"].as_array_mut().unwrap();
    identities.retain(|identity| !identity.to_string().contains(unused));
    let flow = &mut frozen["workflow"];
    flow["operations"].as_object_mut().unwrap().remove(unused);
    for step in [
        "withdraw",
        "confirm-withdrawal",
        "withdrawn",
        "decided-late",
    ] {
        flow["steps"].as_object_mut().unwrap().remove(step);
        flow["outcomes"].as_object_mut().unwrap().remove(step);
    }
    flow["steps"]["await-review"]["onTimeout"] = json!("overdue");
    flow["steps"]["overdue"] = json!({"type":"finish","outcome":"overdue"});
    flow["outcomes"]["overdue"] = json!({"type":"null"});
    flow["completionCutoffs"] = json!(["await-review"]);
    flow["reminders"] = json!({"await-review":{"afterSeconds":604800,
        "call":flow["steps"]["notify"]["call"],
        "input":{"type":"literal","value":{
            "senderProfile":"transactional","to":{"email":"permits@example.invalid"},
            "template":{"id":"check-the-review","version":"1"},"locale":"en","data":{"office":"permits"}
        }}
    }});
    flow["followUp"] = json!({"overdue":{"office":"permits","work":"Check the original request","resolution":"recorded-reference"}});
    flow["deadlineFollowUp"] = json!({"office":"permits","work":"Confirm any earlier effects"});
    let definition = Definition::from_snapshot(&frozen.to_string()).unwrap();
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001","applicationVersion":"3",
        "applicationDigest":format!("sha256:{}", "a".repeat(64)),"email":"applicant@example.invalid"});
    (definition, input)
}

/// Every wait has reached the time of its reminder.
const REMINDER_DUE: &str = "UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '604801 seconds',
        timeout_at=clock_timestamp()+interval '3 days',not_before=clock_timestamp();
     UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '1 minute' WHERE state='pending'";

/// Reminders that hang hold the lanes of the review connection, because they
/// go out inside its waits. Each holds one for one attempt, not for good.
#[tokio::test]
async fn hanging_reminders_delay_new_reviews_but_do_not_stop_them() {
    let services = Services::new(&[("notices", Answer::Never)]);
    let rig = Rig::new(services.clone()).await;
    let (definition, input) = reviews_with_a_reminder();
    for _ in 0..5 {
        rig.admit(&definition, input.clone()).await;
    }
    let lanes = rig.lanes_with(&[("review", 4, false), ("notices", 4, false)]);
    let _loop = Loop::start(&lanes);
    let waits = |condition: &str| {
        let query = format!(
            "SELECT count(*) FROM {}.completion_waits WHERE {condition}",
            rig.namespace
        );
        let client = &rig.client;
        async move {
            client
                .query_one(&query, &[])
                .await
                .unwrap()
                .get::<_, i64>(0)
        }
    };
    // A read counts before its answer is saved, and the save sets the next one.
    let saved = format!(
        "observations>0 AND run_id IN (SELECT run_id FROM {}.jobs WHERE state='pending')",
        rig.namespace
    );
    until("five reviews wait after a first read", || async {
        waits(&saved).await == 5
    })
    .await;
    rig.sql(REMINDER_DUE).await;
    until("four reminders hang", || async {
        services.running("notices") == 4
    })
    .await;
    let run = rig.admit(&definition, input).await;
    until("the new review is submitted", || async {
        rig.job(run, "submit-review").await.0 == "delivered"
    })
    .await;
}

/// A Transform runs on the thread that also answers the health check. One
/// thread serves both here, as on a small machine.
#[tokio::test(flavor = "current_thread")]
async fn transforms_near_their_limit_leave_time_for_other_requests() {
    let turns = crate::functions::MAXIMUM_FUNCTION_OPERATIONS / 5;
    let rig = Rig::new(Services::new(&[])).await;
    let definition = load(HEAVY, &FUNCTIONS.replace("TURNS", &turns.to_string()));
    let mut runs = Vec::new();
    for _ in 0..24 {
        runs.push(rig.call(&definition).await);
    }
    let longest = Arc::new(StdMutex::new(Duration::ZERO));
    let other_requests = tokio::spawn({
        let longest = longest.clone();
        async move {
            loop {
                let begun = Instant::now();
                tokio::time::sleep(Duration::from_millis(5)).await;
                let mut longest = longest.lock().unwrap();
                *longest = (*longest).max(begun.elapsed());
            }
        }
    });
    let lanes = rig.lanes();
    let _loop = Loop::start(&lanes);
    rig.ended(&runs).await;
    other_requests.abort();
    let longest = *longest.lock().unwrap();
    assert!(
        longest < Duration::from_secs(2),
        "a request waited {longest:?}, and a health check has three seconds"
    );
}

/// The lease of a step follows the call of its connection. A kill therefore
/// holds a case for no longer than its own service may take.
#[tokio::test]
async fn a_lease_lasts_as_long_as_the_call_of_its_connection() {
    let services = Services::new(&[]);
    let mut rig = Rig::new(services).await;
    let longest = crate::external_http::LONGEST_ATTEMPT;
    let times = [("casework", ATTEMPT_TIMEOUT), ("tax", longest)];
    let times = times.map(|(name, time)| (name.to_owned(), time));
    rig.store = Arc::new(
        (*rig.store)
            .clone()
            .with_attempt_timeouts(times.into_iter()),
    );
    let dispatchers = rig.store.lane_dispatchers().unwrap();
    for (connection, seconds) in [("casework", 15.0), ("tax", 131.0), ("gone", 15.0)] {
        let run = rig.call(&call(connection)).await;
        rig.lease(&dispatchers, "call").await;
        let lease: f64 = rig
            .client
            .query_one(
                &format!(
                    "SELECT EXTRACT(EPOCH FROM lease_expires_at-attempt_started_at)::float8
                     FROM {}.jobs WHERE run_id=$1 AND step='call'",
                    rig.namespace
                ),
                &[&run],
            )
            .await
            .unwrap()
            .get(0);
        assert!((lease - seconds).abs() < 0.5, "{connection}: {lease}");
    }
}

#[tokio::test]
async fn the_metrics_name_the_configured_connections_alone() {
    let services = Services::new(&[("tax", Answer::Never), ("gone", Answer::Never)]);
    let mut rig = Rig::new(services.clone()).await;
    let names = ["casework", "tax"].map(str::to_owned);
    rig.store = Arc::new(
        (*rig.store)
            .clone()
            .with_attempt_timeouts(names.into_iter().map(|name| (name, ATTEMPT_TIMEOUT))),
    );
    let (tax, gone) = (call("tax"), call("gone"));
    for _ in 0..3 {
        rig.call(&tax).await;
        rig.call(&gone).await;
    }
    rig.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '90 seconds'")
        .await;
    let lanes = rig.lanes();
    let _loop = Loop::start(&lanes);
    until("both services hang", || async {
        services.running("tax") == 2 && services.running("gone") == 1
    })
    .await;
    let load = rig
        .store
        .connection_load(ScrapeDeadline::from(Instant::now()))
        .await
        .unwrap();
    assert_eq!(load.len(), 2);
    assert_eq!(
        (
            load[0].connection.as_str(),
            load[0].running_steps,
            load[0].oldest_due_age_seconds
        ),
        ("casework", 0, 0)
    );
    assert_eq!(
        (load[1].connection.as_str(), load[1].running_steps),
        ("tax", 2)
    );
    assert!((90..120).contains(&load[1].oldest_due_age_seconds));
}

/// The service answers nobody, so its commands end in doubt. Three cases need
/// a person, and at most one more that was out. The others are not claimed: no
/// attempt, no mark, no doubt. The other services go on.
#[tokio::test]
async fn three_failures_hold_the_other_cases_of_a_service_back() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let casework = call("casework");
    let _loop = rig
        .paused("tax", &[("casework", 4, false), ("tax", 2, true)])
        .await;
    let mut others = Vec::new();
    for _ in 0..3 {
        others.push(rig.call(&casework).await);
    }
    rig.ended(&others).await;
    let failed = services.calls_to("tax");
    assert_eq!(rig.jobs("connection='tax' AND uncertain").await, failed);
    assert_eq!(
        rig.jobs("connection='tax' AND state='pending' AND attempt=0 AND command IS NULL AND NOT uncertain")
            .await,
        8 - failed
    );
}

/// A clear refusal is an answer. Nothing is held back for it.
#[tokio::test]
async fn refusals_hold_nothing_back() {
    let services = Services::new(&[("tax", Answer::Refusal)]);
    let rig = Rig::new(services.clone()).await;
    let tax = call("tax");
    for _ in 0..8 {
        rig.call(&tax).await;
    }
    let _loop = Loop::start(&rig.lanes());
    until("every case is refused", || async {
        services.calls_to("tax") == 8
    })
    .await;
}

/// The end of a wait works only through an attempt of the wait. The read
/// answers while the commands hang, and that does not end the pause: the
/// withdrawal, a command, is held back.
#[tokio::test]
async fn a_wait_reaches_its_end_while_its_connection_is_paused() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let run = waiting(&rig).await;
    let _loop = rig.paused("review", &[("review", 2, false)]).await;
    let called = services.calls_to("review");
    rig.sql(
        "UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second',
            started_at=clock_timestamp()-interval '1 hour',not_before=clock_timestamp();
         UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE step='await-review'",
    )
    .await;
    until("the wait has ended", || async {
        rig.store.status(run).await.unwrap().step == "withdraw"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(services.calls_to("review"), called, "no command was sent");
    let (state, attempt, uncertain, _) = rig.job(run, "withdraw").await;
    assert_eq!((state.as_str(), attempt, uncertain), ("pending", 0, false));
}

/// The author said what to do when the service is away. The step keeps its
/// attempts and gets there, however long the pause is.
#[tokio::test]
async fn a_step_with_a_failure_route_takes_it_while_its_connection_is_paused() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let _loop = rig.paused("tax", &[("tax", 2, true)]).await;
    services.answer("tax", Answer::Unavailable);
    let run = rig.call(&load(READ, FUNCTIONS)).await;
    let first = "step='read' AND state='pending' AND attempt=1";
    until("the read has failed once", || async {
        rig.jobs(first).await == 1
    })
    .await;
    rig.sql("UPDATE {schema}.jobs SET attempt=9,next_attempt_at=clock_timestamp() WHERE step='read' AND state='pending'")
        .await;
    rig.ended(&[run]).await;
    let ended = rig.store.status(run).await.unwrap();
    assert_eq!(ended.outcome.as_deref(), Some("unavailable"));
}

/// The limit of the case goes on. A case that was held back until then ends as
/// expired, and nothing about it is in doubt.
#[tokio::test]
async fn a_case_that_was_held_back_until_its_limit_expires_without_doubt() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let _loop = rig.paused("tax", &[("tax", 2, true)]).await;
    let failed = services.calls_to("tax");
    rig.sql(
        "UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'
          WHERE run_id IN (SELECT run_id FROM {schema}.jobs WHERE state='pending')",
    )
    .await;
    until("the cases have expired", || async {
        rig.jobs("state='expired' AND NOT uncertain AND command IS NULL")
            .await
            == 8 - failed
    })
    .await;
    assert_eq!(services.calls_to("tax"), failed, "nothing more was sent");
}

/// A command that may have arrived waits in the pause like the others, but its
/// doubt stays. After the limit only a person can end the case.
#[tokio::test]
async fn a_command_in_doubt_that_reaches_its_limit_in_a_pause_needs_a_person() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let dispatchers = rig.store.lane_dispatchers().unwrap();
    let mut runs = Vec::new();
    // The first repeats by itself. A person sends the second one again.
    for answer in [Answer::Lost, Answer::Doubt] {
        services.answer("tax", answer);
        let run = rig.call(&call("tax")).await;
        let job = rig.lease(&dispatchers, "call").await;
        let sent = rig.worker().send(&job).await.unwrap();
        dispatchers.finish(&job, sent).await.unwrap();
        if answer == Answer::Doubt {
            rig.store.retry_same(run, BINDING).await.unwrap();
        }
        let (state, _, uncertain, _) = rig.job(run, "call").await;
        assert_eq!((state.as_str(), uncertain), ("pending", true));
        // The pause has to begin without this case.
        rig.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()+interval '30 minutes' WHERE state='pending'")
            .await;
        runs.push(run);
    }
    let _loop = rig.paused("tax", &[("tax", 2, true)]).await;
    let called = services.calls_to("tax");
    rig.due_now().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for run in &runs {
        let (state, ..) = rig.job(*run, "call").await;
        assert_eq!(state, "pending", "it waits in the pause");
    }

    rig.sql(
        "UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'
          WHERE run_id IN (SELECT run_id FROM {schema}.jobs WHERE state='pending' AND uncertain)",
    )
    .await;
    for run in runs {
        until("the case has reached its limit", || async {
            rig.job(run, "call").await.3.as_deref() == Some("deadline-reached")
        })
        .await;
        let status = rig.store.status(run).await.unwrap();
        assert_eq!(status.state, "attention", "the case needs a person");
        assert!(status.uncertain);
        let refusal = rig.store.retry_same(run, BINDING).await.unwrap_err();
        assert_eq!(refusal.code, "retry-refused");
    }
    assert_eq!(services.calls_to("tax"), called, "nothing more was sent");
}

/// Every case has the last ten minutes of its hour left, and every step that is
/// pending has been due for eleven minutes.
const NEAR_LIMIT: &str = "UPDATE {schema}.runs SET admitted_at=clock_timestamp()-interval '50 minutes',
        deadline_at=clock_timestamp()+interval '10 minutes';
     UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '11 minutes' WHERE state='pending'";

/// A message that may have arrived and that goes again by itself.
async fn in_doubt(rig: &Rig, connection: &'static str) -> Uuid {
    let dispatchers = rig.store.lane_dispatchers().unwrap();
    rig.services.answer(connection, Answer::Lost);
    let run = rig.call(&call(connection)).await;
    let job = rig.lease(&dispatchers, "call").await;
    let sent = rig.worker().send(&job).await.unwrap();
    dispatchers.finish(&job, sent).await.unwrap();
    let (state, attempt, uncertain, _) = rig.job(run, "call").await;
    assert_eq!((state.as_str(), attempt, uncertain), ("pending", 1, true));
    run
}

/// Before the limit a person can still send the command again, so it is held in
/// time. A step that they sent again is not held a second time.
#[tokio::test]
async fn a_command_in_doubt_is_held_before_its_limit_in_a_pause() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let run = in_doubt(&rig, "tax").await;
    // The pause has to begin without this case.
    rig.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()+interval '30 minutes' WHERE state='pending'")
        .await;
    let _loop = rig.paused("tax", &[("tax", 2, true)]).await;
    let called = services.calls_to("tax");
    rig.sql(NEAR_LIMIT).await;
    assert!(!rig.store.hold_doubts_near_limit().await);

    let held = Some("held-before-limit".to_owned());
    let job = rig.job(run, "call").await;
    assert_eq!(job, ("unknown".into(), 1, true, held.clone()));
    let status = rig.store.status(run).await.unwrap();
    assert_eq!(
        (status.state.as_str(), status.failure_code),
        ("attention", held)
    );
    let inspected = rig.store.inspect(run, BINDING).await.unwrap();
    let inspected = serde_json::to_value(inspected).unwrap();
    assert_eq!(inspected["recovery"]["retryAllowed"], true, "{inspected}");
    let others = "failure_code='held-before-limit'";
    assert_eq!(rig.jobs(others).await, 1, "the cases without a doubt wait");

    rig.store.retry_same(run, BINDING).await.unwrap();
    rig.sql(NEAR_LIMIT).await;
    assert!(!rig.store.hold_doubts_near_limit().await);
    let (state, attempt, uncertain, _) = rig.job(run, "call").await;
    assert_eq!((state.as_str(), attempt, uncertain), ("pending", 0, true));
    assert_eq!(services.calls_to("tax"), called, "nothing more was sent");
}

/// Nobody has to look at the receiver of a command that was never sent, or that
/// certainly did not arrive. These cases wait until the limit and expire.
#[tokio::test]
async fn a_step_that_was_never_in_doubt_is_not_held_before_its_limit() {
    let services = Services::new(&[("tax", Answer::Unavailable)]);
    let rig = Rig::new(services.clone()).await;
    let dispatchers = rig.store.lane_dispatchers().unwrap();
    let refused = rig.call(&call("tax")).await;
    let job = rig.lease(&dispatchers, "call").await;
    let sent = rig.worker().send(&job).await.unwrap();
    dispatchers.finish(&job, sent).await.unwrap();
    let unsent = rig.call(&call("tax")).await;
    rig.sql(NEAR_LIMIT).await;
    rig.store.metrics().set_connection_paused("tax", true);
    assert!(!rig.store.hold_doubts_near_limit().await);
    for (run, attempts) in [(refused, 1), (unsent, 0)] {
        let (state, attempt, uncertain, _) = rig.job(run, "call").await;
        let expected = ("pending", attempts, false);
        assert_eq!((state.as_str(), attempt, uncertain), expected);
        assert_eq!(rig.state(run).await, "running");
    }

    rig.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    // One claim ends both first, and then finds nothing to send.
    let claimed = dispatchers.claim(ClaimMaintenance::Run, Vec::new()).await;
    assert!(matches!(claimed, Ok(Claim::Idle)));
    for run in [refused, unsent] {
        assert_eq!(rig.state(run).await, "expired");
    }
    assert_eq!(services.calls_to("tax"), 1);
}

/// A step that waits in a long queue goes out by itself, also near its limit.
/// Only the step of the paused connection needs a person.
#[tokio::test]
async fn a_command_in_doubt_that_waits_in_a_queue_is_not_held() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let held = in_doubt(&rig, "land").await;
    rig.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()+interval '30 minutes' WHERE state='pending'")
        .await;
    let mut queue = vec![in_doubt(&rig, "tax").await];
    for _ in 0..6 {
        queue.push(rig.call(&call("tax")).await);
    }
    rig.sql(NEAR_LIMIT).await;
    rig.store.metrics().set_connection_paused("land", true);
    assert!(!rig.store.hold_doubts_near_limit().await);
    assert_eq!(rig.job(held, "call").await.0, "unknown");
    assert_eq!(rig.job(queue[0], "call").await.0, "pending");

    services.answer("tax", Answer::After(Duration::ZERO));
    let _loop = Loop::start(&rig.lanes());
    rig.ended(&queue).await;
}

/// A start begins without a pause. So a step that was due while Coordinator was
/// off goes out, also when the process before had paused the connection.
#[tokio::test]
async fn a_start_holds_no_command_in_doubt_while_the_service_answers() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let run = in_doubt(&rig, "tax").await;
    rig.store.metrics().set_connection_paused("tax", true);
    rig.sql(NEAR_LIMIT).await;

    let next = rig.next_process(FLOWS).await;
    let lanes = next.lanes();
    assert!(!next.store.hold_doubts_near_limit().await);
    assert_eq!(next.job(run, "call").await.0, "pending");
    services.answer("tax", Answer::After(Duration::ZERO));
    let _loop = Loop::start(&lanes);
    next.ended(&[run]).await;
}

/// A cancel locks the step and changes only the run. The sweep that waited for
/// the lock sees the cancel, and does not promise a retry.
#[tokio::test]
async fn a_cancel_at_the_same_moment_keeps_a_command_in_doubt_from_being_held() {
    let rig = Rig::new(Services::new(&[])).await;
    let run = in_doubt(&rig, "tax").await;
    rig.sql(NEAR_LIMIT).await;
    rig.store.metrics().set_connection_paused("tax", true);
    let mut other = connect(&rig.url).await;
    let cancel = other.transaction().await.unwrap();
    let ns = &rig.namespace;
    let session: i32 = cancel
        .query_one(
            &format!("SELECT pg_backend_pid() FROM {ns}.jobs WHERE run_id=$1 FOR UPDATE"),
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    let requested = format!("UPDATE {ns}.runs SET cancel_requested=true WHERE run_id=$1");
    cancel.execute(&requested, &[&run]).await.unwrap();

    let store = rig.store.clone();
    let sweep = tokio::spawn(async move { store.hold_doubts_near_limit().await });
    until("the sweep waits for the cancel", || async {
        let waits =
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))";
        rig.client
            .query_one(waits, &[&session])
            .await
            .unwrap()
            .get(0)
    })
    .await;
    cancel.commit().await.unwrap();
    assert!(!sweep.await.unwrap());
    let (state, _, uncertain, _) = rig.job(run, "call").await;
    assert_eq!((state.as_str(), uncertain), ("pending", true));
}

/// The last quarter of the time of a case counts, at most one day of it, and
/// only a step that waited for ten minutes. A restore, a cancel and the limit
/// itself have their own rules. The connection is paused in every case.
#[tokio::test]
async fn a_command_in_doubt_is_held_only_when_it_waits_near_its_limit() {
    const LONG: &str = "UPDATE {schema}.runs SET admitted_at=clock_timestamp()-interval '10 days',deadline_at=clock_timestamp()+interval";
    for (change, held) in [
        (String::new(), true),
        ("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '9 minutes'".into(), false),
        ("UPDATE {schema}.runs SET admitted_at=clock_timestamp()-interval '40 minutes',deadline_at=clock_timestamp()+interval '20 minutes'".into(), false),
        (format!("{LONG} '25 hours'"), false),
        (format!("{LONG} '23 hours'"), true),
        ("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'".into(), false),
        ("UPDATE {schema}.runs SET cancel_requested=true".into(), false),
        ("UPDATE {schema}.runs SET restore_review_required=true".into(), false),
        ("UPDATE {schema}.control SET restore_hold=true".into(), false),
    ] {
        let rig = Rig::new(Services::new(&[])).await;
        let run = in_doubt(&rig, "tax").await;
        rig.store.metrics().set_connection_paused("tax", true);
        rig.sql(NEAR_LIMIT).await;
        rig.sql(&change).await;
        assert!(!rig.store.hold_doubts_near_limit().await, "{change}");
        let expected = if held { "unknown" } else { "pending" };
        assert_eq!(rig.job(run, "call").await.0, expected, "{change}");
    }
}

/// A withdrawal repeats until the limit, also when its answer was lost. A hold
/// would end it too early.
#[tokio::test]
async fn a_withdrawal_in_doubt_is_not_held_before_its_limit() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let run = waiting(&rig).await;
    services.answer("review", Answer::Lost);
    rig.sql(
        "UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second',
            started_at=clock_timestamp()-interval '1 hour',not_before=clock_timestamp();
         UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE step='await-review'",
    )
    .await;
    // The test claims by itself. After `drain` nothing is claimed or sent, so
    // only the sweep can still change the step.
    let lanes = rig.lanes_with(&[("review", 2, false)]);
    let lost = "step='withdraw' AND state='pending' AND uncertain AND attempt>0";
    until("the answer to the withdrawal is lost", || async {
        let claimed = lanes.tick(Duration::from_millis(10), std::future::pending());
        claimed.await.unwrap();
        rig.jobs(lost).await == 1
    })
    .await;
    lanes.drain().await;
    let before = rig.job(run, "withdraw").await;
    assert_eq!((before.0.as_str(), before.2), ("pending", true));
    rig.store.metrics().set_connection_paused("review", true);
    rig.sql(NEAR_LIMIT).await;
    assert!(!rig.store.hold_doubts_near_limit().await);
    assert_eq!(rig.job(run, "withdraw").await, before);
}

/// While the service is down, one case at a time tries it. The first clear
/// answer sends all of them, and nobody does anything for it.
#[tokio::test]
async fn one_case_tries_until_the_service_answers_and_all_go_on() {
    let services = Services::new(&[("tax", Answer::Unavailable)]);
    let rig = Rig::new(services.clone()).await;
    let tax = call("tax");
    let mut runs = Vec::new();
    for _ in 0..12 {
        runs.push(rig.call(&tax).await);
    }
    const PAUSE: &[Duration] = &[Duration::from_millis(400)];
    let lanes = rig.lanes_that_pause(&[("tax", 2, true)], PAUSE);
    let paused = || rig.store.metrics().connection_paused("tax");
    assert!(!paused());
    let _loop = Loop::start(&lanes);
    until("the connection is paused", || async { paused() }).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = services.calls_to("tax");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let tries = services.calls_to("tax") - before;
    assert!((2..=5).contains(&tries), "{tries} tries in two seconds");
    assert!(rig.jobs("connection='tax' AND attempt=0").await > 0);
    services.answer("tax", Answer::After(Duration::ZERO));
    rig.ended(&runs).await;
    assert!(!paused());
}

/// A command in doubt whose day is over goes to a person. Nobody asked the
/// service, so as the one try of a paused connection it uses up nothing.
#[tokio::test]
async fn a_repeat_that_comes_too_late_says_nothing_about_the_service() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let dispatchers = rig.store.lane_dispatchers().unwrap();
    services.answer("casework", Answer::Lost);
    let run = rig.call(&call("casework")).await;
    let job = rig.lease(&dispatchers, "call").await;
    let sent = rig.worker().send(&job).await.unwrap();
    assert_eq!(job.job.heard.get().unwrap().reply, Reply::Missing);
    dispatchers.finish(&job, sent).await.unwrap();
    assert_eq!(services.calls(), 1);
    let record = || sent_record::sent_record(&rig.client, &rig.namespace, run, "call");
    let mut first = record().await.unwrap();
    first["firstSentAt"] = json!(chrono::Utc::now() - chrono::Duration::hours(25));
    sent_record::replace_sent_record(&rig.client, &rig.namespace, run, "call", &first).await;
    rig.due_now().await;

    let job = rig.lease(&dispatchers, "call").await;
    let sent = rig.worker().send(&job).await.unwrap();
    assert!(job.job.heard.get().is_none());
    dispatchers.finish(&job, sent).await.unwrap();
    assert_eq!(services.calls(), 1);
    let status = rig.store.status(run).await.unwrap();
    assert_eq!(status.failure_code.as_deref(), Some("repeat-too-late"));
    assert_eq!(record().await, Some(first));

    // An ordinary call of the same service does say something.
    services.answer("casework", Answer::After(Duration::ZERO));
    rig.call(&call("casework")).await;
    let job = rig.lease(&dispatchers, "call").await;
    rig.worker().send(&job).await.unwrap();
    let heard = job.job.heard.get().unwrap();
    assert_eq!((heard.reply, heard.asked), (Reply::Clear, Asks::Work));
}

/// A rig whose outside service `tax` recognises a key for 24 hours, and a
/// workflow that sends it one command.
async fn declared(services: Arc<Services>) -> (Rig, Definition) {
    let mut rig = Rig::new(services).await;
    let connection: ConnectionConfig = serde_json::from_value(json!({
        "type": "external-http", "baseUrl": "http://127.0.0.1:9", "paths": ["bills/status"],
        "commandPath": "bills", "responseSchema": {"type": "object"},
        "repeatedCommand": {
            "acknowledgement": "service-acts-once-per-key-also-while-running",
            "keyRecognizedHours": 24
        }
    }))
    .unwrap();
    let connections = [("tax".to_owned(), connection)].into();
    rig.store = Arc::new((*rig.store).clone().with_connections(&connections));
    let command = load(
        &COMMAND.replace("connection: payments", "connection: tax"),
        COMMAND_FUNCTIONS,
    );
    (rig, command)
}

/// A declared command in doubt waits for its repeat behind the brake. When the
/// limit of its case passes meanwhile, a person has to look at the service.
#[tokio::test]
async fn a_case_in_doubt_that_was_held_back_until_its_limit_needs_a_person() {
    let services = Services::new(&[("tax", Answer::Lost)]);
    let (rig, command) = declared(services.clone()).await;
    let bill = json!({"applicationId": "synthetic-application", "amount": 2500});
    let mut runs = Vec::new();
    for _ in 0..3 {
        runs.push(rig.admit(&command, bill.clone()).await);
    }
    let _loop = Loop::start(&rig.lanes_with(&[("tax", 2, true)]));
    until("the connection is paused", || async {
        rig.store.metrics().connection_paused("tax")
    })
    .await;
    rig.due_now().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for run in &runs {
        let status = rig.store.status(*run).await.unwrap();
        assert_eq!((status.state.as_str(), status.uncertain), ("running", true));
    }

    rig.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    for run in runs {
        until("a person has to look", || async {
            rig.state(run).await == "attention"
        })
        .await;
        let status = rig.store.status(run).await.unwrap();
        assert!(status.uncertain);
        assert_eq!(status.failure_code.as_deref(), Some("deadline-reached"));
    }
    assert_eq!(services.calls_to("tax"), 3, "nothing more was sent");
}

/// The oldest command in doubt is the one try of a paused connection, but its
/// declared time is over. It goes to a person, and the next case tries at once
/// instead of after another pause.
#[tokio::test]
async fn a_declared_time_that_is_over_leaves_the_try_to_the_next_case() {
    // A failed try would hold everything back for longer than this test lasts.
    const PAUSE: &[Duration] = &[Duration::from_millis(400), Duration::from_secs(3600)];
    let services = Services::new(&[("tax", Answer::Lost)]);
    let (rig, command) = declared(services.clone()).await;
    let bill = json!({"applicationId": "synthetic-application", "amount": 2500});

    // Sent 22 hours ago without an answer, and not due yet.
    let late = rig.admit(&command, bill.clone()).await;
    let dispatchers = rig.store.lane_dispatchers().unwrap();
    let job = rig.lease(&dispatchers, "create").await;
    let sent = rig.worker().send(&job).await.unwrap();
    dispatchers.finish(&job, sent).await.unwrap();
    let mut record = sent_record::sent_record(&rig.client, &rig.namespace, late, "create")
        .await
        .unwrap();
    record["firstSentAt"] = json!(chrono::Utc::now() - chrono::Duration::hours(22));
    sent_record::replace_sent_record(&rig.client, &rig.namespace, late, "create", &record).await;
    let due = |when: &str| {
        format!("UPDATE {{schema}}.jobs SET next_attempt_at={when} WHERE run_id='{late}'")
    };
    rig.sql(&due("clock_timestamp()+interval '10 minutes'"))
        .await;

    for _ in 0..3 {
        rig.admit(&command, bill.clone()).await;
    }
    let lanes = rig.lanes_that_pause(&[("tax", 2, true)], PAUSE);
    let _loop = Loop::start(&lanes);
    let paused = || rig.store.metrics().connection_paused("tax");
    until("the connection is paused", || async { paused() }).await;
    assert_eq!(services.calls_to("tax"), 4);

    rig.sql(&due("clock_timestamp()")).await;
    until("a person decides about the late command", || async {
        rig.state(late).await == "attention"
    })
    .await;
    let (_, _, uncertain, code) = rig.job(late, "create").await;
    assert_eq!(
        (uncertain, code.as_deref()),
        (true, Some("repeat-too-late"))
    );
    assert_eq!(services.calls_to("tax"), 4, "nobody asked the service");
    assert!(paused());

    services.answer("tax", Answer::After(Duration::ZERO));
    let next = rig.admit(&command, bill).await;
    rig.ended(&[next]).await;
    until("the connection is free", || async { !paused() }).await;
}

/// A reminder that was out while `apply` recorded other settings: its receipt
/// is kept, so nobody sends it again, and nothing else is claimed.
#[tokio::test]
async fn the_receipt_of_a_reminder_is_kept_after_other_settings_were_applied() {
    let services = Services::new(&[("notices", Answer::Gate)]);
    let rig = Rig::new(services.clone()).await;
    let (definition, input) = reviews_with_a_reminder();
    let run = rig.admit(&definition, input).await;
    let dispatchers = rig.store.lane_dispatchers().unwrap();
    let job = rig.lease(&dispatchers, "submit-review").await;
    let sent = rig.worker().send(&job).await.unwrap();
    dispatchers.finish(&job, sent).await.unwrap();
    rig.sql(REMINDER_DUE).await;
    let lanes = rig.lanes_with(&[("review", 4, false), ("notices", 4, false)]);
    let tick = || lanes.tick(Duration::ZERO, std::future::pending());
    assert!(tick().await.unwrap());
    until("the reminder is out", || async {
        services.running("notices") == 1
    })
    .await;

    rig.sql(&rig.settings("other-settings")).await;
    services.gate.add_permits(1);
    lanes.drain().await;
    let query = format!(
        "SELECT state,receipt IS NOT NULL FROM {}.run_work WHERE run_id=$1",
        rig.namespace
    );
    let work = rig.client.query_one(&query, &[&run]).await.unwrap();
    assert_eq!((work.get(0), work.get(1)), ("accepted", true));
    tick().await.unwrap_err();
    assert_eq!(services.calls_to("notices"), 1);
}

/// A refusal of the settings leaves the record of the first send and the code
/// that a person named for the next one as they were.
#[tokio::test]
async fn a_refusal_of_the_settings_uses_up_no_named_code() {
    let services = Services::new(&[("casework", Answer::Lost)]);
    let rig = Rig::new(services.clone()).await;
    let dispatchers = rig.store.lane_dispatchers().unwrap();
    let run = rig.call(&call("casework")).await;
    let job = rig.lease(&dispatchers, "call").await;
    let sent = rig.worker().send(&job).await.unwrap();
    dispatchers.finish(&job, sent).await.unwrap();
    rig.due_now().await;
    let job = rig.lease(&dispatchers, "call").await;
    let record = || sent_record::sent_record(&rig.client, &rig.namespace, run, "call");
    let mut named = record().await.unwrap();
    named["named"] = json!({"code":"caller-changed","generation":job.fence().generation});
    sent_record::replace_sent_record(&rig.client, &rig.namespace, run, "call", &named).await;

    rig.sql(&rig.settings("other-settings")).await;
    assert!(rig.worker().send(&job).await.is_err());
    assert_eq!(record().await, Some(named));
    assert_eq!(services.calls(), 1);
    let (state, attempt, uncertain, _) = rig.job(run, "call").await;
    assert_eq!((state.as_str(), attempt, uncertain), ("leased", 2, true));

    // With the applied settings the same attempt sends, and uses the name up.
    rig.sql(&rig.settings(SETTINGS)).await;
    rig.worker().send(&job).await.unwrap();
    assert_eq!(services.calls(), 2);
    assert!(record().await.unwrap().get("named").is_none());
}

/// A store that was opened for recovery compares no settings, so its lanes get
/// no step.
#[tokio::test]
async fn the_lanes_of_a_recovery_only_process_claim_nothing() {
    let services = Services::new(&[]);
    let mut rig = Rig::new(services.clone()).await;
    let run = rig.call(&call("casework")).await;
    let session = (
        crate::store::SessionMode::RecoveryOnly,
        "synthetic".to_owned(),
    );
    rig.store = Arc::new(
        (*rig.store)
            .clone()
            .without_settings()
            .with_session(session),
    );
    let lanes = rig.lanes();
    let tick = lanes.tick(Duration::ZERO, std::future::pending());
    tick.await.unwrap_err();
    assert_eq!(rig.job(run, "call").await.0, "pending");
    assert_eq!(services.calls(), 0);
}

/// Cases that fail because of their content pause the connection, but they do
/// not keep a correct case behind all of them.
#[tokio::test]
async fn a_correct_case_goes_on_before_the_faulty_ones_have_tried() {
    let services = Services::new(&[("tax", Answer::ByContent)]);
    let rig = Rig::new(services.clone()).await;
    let tax = call("tax");
    for _ in 0..20 {
        rig.admit(&tax, json!({"faulty":true})).await;
    }
    const PAUSE: &[Duration] = &[Duration::from_millis(400)];
    let _loop = Loop::start(&rig.lanes_that_pause(&[("tax", 2, true)], PAUSE));
    until("the connection is paused", || async {
        rig.store.metrics().connection_paused("tax")
    })
    .await;
    let correct = rig.call(&tax).await;
    rig.ended(&[correct]).await;
    let untried = rig.jobs("connection='tax' AND attempt=0").await;
    assert!(untried >= 5, "only {untried} faulty cases have not tried");
}

/// A service can hang on its work and answer reads. Failed work holds back
/// nothing but work, so the reads run beside each other.
#[tokio::test]
async fn reads_go_on_while_the_work_of_their_connection_is_paused() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let _loop = rig.paused("tax", &[("tax", 2, true)]).await;
    services.answer("tax", Answer::Gate);
    let read = READ
        .replace("      onFailure: unavailable\n", "")
        .replace(
            "    unavailable: {type: finish, outcome: unavailable}\n",
            "",
        )
        .replace(", unavailable: {type: 'null'}", "");
    let read = load(&read, FUNCTIONS);
    for _ in 0..2 {
        rig.call(&read).await;
    }
    until("both reads are out", || async {
        services.running("tax") == 2
    })
    .await;
    assert!(rig.store.metrics().connection_paused("tax"));
}

/// The lane of a try can crash. Its place is free then, and the next step tries.
#[tokio::test]
async fn a_try_that_crashed_leaves_its_place_to_the_next_step() {
    let services = Services::new(&[("tax", Answer::Unavailable)]);
    let rig = Rig::new(services.clone()).await;
    let tax = call("tax");
    for _ in 0..12 {
        rig.call(&tax).await;
    }
    const PAUSE: &[Duration] = &[Duration::from_millis(400)];
    let _loop = Loop::start(&rig.lanes_that_pause(&[("tax", 2, true)], PAUSE));
    until("the connection is paused", || async {
        rig.store.metrics().connection_paused("tax")
    })
    .await;
    services.answer("tax", Answer::Crash);
    let before = services.calls_to("tax");
    until("another step tries after the crash", || async {
        services.calls_to("tax") >= before + 3
    })
    .await;
}

/// Each process counts by itself: one that starts while another holds the steps
/// back makes its own three tries.
#[tokio::test]
async fn each_process_counts_the_failures_by_itself() {
    let services = Services::new(&[]);
    let rig = Rig::new(services.clone()).await;
    let shares = &[("tax", 2, true)];
    let _first = rig.paused("tax", shares).await;
    let failed = services.calls_to("tax");
    let next = rig.next_process(FLOWS).await;
    let _second = Loop::start(&next.lanes_with(shares));
    until("the second process has paused it, too", || async {
        next.store.metrics().connection_paused("tax")
    })
    .await;
    assert!(services.calls_to("tax") >= failed + 3);
}
