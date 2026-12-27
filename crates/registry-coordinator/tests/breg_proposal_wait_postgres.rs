// SPDX-License-Identifier: Apache-2.0
//! A wait-for step follows a BReg Proposal. Each answered read keeps what the
//! Proposal showed on the wait, and inspection shows it with the "Open the
//! request" link. The observation ends with the wait. Isolated synthetic
//! PostgreSQL proof. Missing database configuration fails.
#![cfg(feature = "postgres-test")]

#[path = "support/sent_record.rs"]
mod sent_record;
mod support;

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use registry_breg_client::BRegProblemCode;
use registry_coordinator::{
    adapters::HttpAdapters,
    authoring,
    definition::{CallAs, CompletionDefinition, Definition},
    protocol::{
        AdapterSet, CallOutcome, CallRequest, CompletionObservation, Operation, ProposalObservation,
    },
    reason::{CoordinatorReason, CoordinatorReasonCode},
    runtime::RuntimeConfig,
    store::{
        Actor, EffectState, ExpectedRetry, ProposalTurn, RetryBlockReason, RunInspection,
        RunListFilter, RunStatus, StepStatus, Store,
    },
    worker::Worker,
};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use uuid::Uuid;
use wiremock::{
    http::HeaderValue,
    matchers::{method, path},
    Mock, MockServer, Request, ResponseTemplate,
};

const ACTION: &str = "correct-address";
const REVISION: &str = "sha256:1e2b7f1e425c009616e0ffd8123583f9a8c3f95ebb8a001679dd96c7521c6120";
const PROPOSAL: &str = "0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";
const RUNTIME: &str =
    include_str!("../../../products/coordinator/examples/delayed-follow-up/runtime.yaml");

/// A run that reads one Proposal, follows it, and finishes with the outcome
/// it observes, or with `late` when the wait times out.
fn project() -> Value {
    let mut steps = json!({
        "call": {"type": "call", "operation": "follow", "input": {"type": "input"}, "next": "await"},
        "await": {"type": "wait-for", "completion": {"step": "call", "name": "proposal"},
            "timeoutSeconds": 86400, "next": "decide", "onTimeout": "late"},
        "decide": {"type": "choose", "choose": {"type": "step", "step": "await", "path": "/outcome"},
            "cases": {}},
        "late": {"type": "finish", "outcome": "late"}
    });
    let mut outcomes = json!({"late": {"type": "null"}});
    for case in ["applied", "rejected", "cancelled"] {
        steps["decide"]["cases"][case] = json!(case);
        steps[case] = json!({"type": "finish", "outcome": case});
        outcomes[case] = json!({"type": "null"});
    }
    json!({
        "apiVersion": authoring::API_VERSION, "kind": authoring::KIND,
        "project": {"id": "proposal-wait", "version": "1"},
        "contracts": {"facilities": {"type": "breg", "source": "facilities.json"}},
        "operations": {"follow": {"uses": "breg.read-proposal/v1", "connection": "applications",
            "action": {"contract": "facilities", "id": ACTION}}},
        "workflow": {"input": {"operationInput": "follow"}, "deadlineSeconds": 2_592_000,
            "start": "call", "steps": steps, "outcomes": outcomes}
    })
}

fn receipt_for(proposal: &str) -> Value {
    json!({"proposalId": proposal, "actionId": ACTION, "actionRevision": REVISION,
        "submissionVersion": 1, "state": "submitted"})
}

fn seen(state: &str, turn: &str, refusal: Option<&str>) -> ProposalObservation {
    ProposalObservation {
        state: state.into(),
        turn: Some(turn.into()),
        submission_version: 1,
        handoff_refusal: refusal.map(Into::into),
    }
}

fn followed(proposal: ProposalObservation, read: CompletionObservation) -> CompletionObservation {
    CompletionObservation::Followed {
        proposal,
        read: Box::new(read),
    }
}

fn waiting(turn: &str) -> CompletionObservation {
    followed(
        seen("submitted", turn, None),
        CompletionObservation::Pending { retry_after: None },
    )
}

fn applied() -> CompletionObservation {
    followed(
        seen("applied", "nobody", None),
        CompletionObservation::Settled(json!({"outcome": "applied", "proposalId": PROPOSAL,
            "submissionVersion": 1, "actionRevision": REVISION, "input": {}})),
    )
}

struct Fake {
    reads: Mutex<VecDeque<CompletionObservation>>,
    read_count: AtomicUsize,
    /// How long one read takes.
    read_time: Duration,
}

impl Fake {
    fn new(reads: Vec<CompletionObservation>) -> Arc<Self> {
        Self::slow(reads, Duration::ZERO)
    }

    fn slow(reads: Vec<CompletionObservation>, read_time: Duration) -> Arc<Self> {
        Arc::new(Self {
            reads: Mutex::new(reads.into()),
            read_count: AtomicUsize::new(0),
            read_time,
        })
    }

    fn reads(&self) -> usize {
        self.read_count.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl AdapterSet for Fake {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        assert_eq!(request.operation, Operation::ReadProposal);
        CallOutcome::Success(receipt_for(
            request.input["proposalId"].as_str().expect("a Proposal id"),
        ))
    }

    async fn observe_completion(
        &self,
        request: &CallRequest,
        accepted: &Value,
        _completion: &CompletionDefinition,
    ) -> CompletionObservation {
        assert_eq!(request.connection, "applications");
        assert_eq!(
            accepted,
            &receipt_for(accepted["proposalId"].as_str().expect("a Proposal id"))
        );
        self.read_count.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.read_time).await;
        self.reads
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| waiting("official"))
    }
}

struct Harness {
    url: String,
    namespace: String,
    store: Arc<Store>,
    definition: Definition,
    project: tempfile::TempDir,
}

async fn harness() -> Harness {
    harness_for(project()).await
}

/// One tick is one attempt here, so an attempt that a stalled database uses up
/// before the read is sent would show as a missing request. No test of this
/// file is about the length of an attempt.
async fn connect(url: &str, namespace: &str) -> Arc<Store> {
    let store = Store::connect(url, namespace)
        .await
        .expect("local disposable connection");
    let longest = Duration::from_secs(120);
    let longest = ["applications", "notices"].map(|name| (name.to_owned(), longest));
    Arc::new(store.with_attempt_timeouts(longest.into_iter()))
}

async fn harness_for(workflow: Value) -> Harness {
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").expect(
        "COORDINATOR_TEST_DATABASE_URL must name a disposable synthetic PostgreSQL 17+ database",
    );
    let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
    let store = connect(&url, &namespace).await;
    store.migrate().await.expect("isolated migration");
    let project = tempfile::tempdir().expect("project");
    std::fs::write(project.path().join("workflow.yaml"), workflow.to_string()).expect("workflow");
    std::fs::write(
        project.path().join("facilities.json"),
        include_str!("fixtures/breg-contracts/facilities.contract.json"),
    )
    .expect("contract");
    let definition = Definition::load(project.path()).expect("valid synthetic definition");
    Harness {
        url,
        namespace,
        store,
        definition,
        project,
    }
}

fn party_project() -> Value {
    let mut project = project();
    let flow = &mut project["workflow"];
    flow["actingFor"] = json!({"type": "starter", "party": {"input": "/partyId"}});
    flow["input"] = json!({
        "type": "object", "additionalProperties": false, "required": ["partyId", "proposalId"],
        "properties": {
            "partyId": {"type": "string", "format": "uuid"},
            "proposalId": {"type": "string", "format": "uuid"}
        }
    });
    let call = &mut flow["steps"]["call"];
    call["input"] = json!({"type": "fields", "fields": {
        "proposalId": {"type": "input", "path": "/proposalId"}
    }});
    call["as"] = json!("party");
    call["onDeclaredRefusal"] = json!("refused");
    flow["steps"]["refused"] = json!({"type": "finish", "outcome": "refused"});
    flow["outcomes"]["refused"] = json!({"type": "null"});
    project
}

fn operator() -> Actor {
    Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: "synthetic-operator".into(),
        client_id: "synthetic-operator-client".into(),
        operator: true,
    }
}

/// The observation a wait keeps, as the database holds it.
struct Kept {
    observation: Option<Value>,
    observed_at: Option<DateTime<Utc>>,
    state_since: Option<DateTime<Utc>>,
}

impl Harness {
    async fn admit(&self) -> Uuid {
        self.admit_following(PROPOSAL).await
    }

    async fn admit_following(&self, proposal: &str) -> Uuid {
        self.store
            .admit(
                &self.definition,
                json!({"proposalId": proposal}),
                "synthetic-producer",
                &Uuid::new_v4().to_string(),
                "binding-a",
            )
            .await
            .expect("admit")
    }

    async fn client(&self) -> tokio_postgres::Client {
        let (client, connection) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .expect("test connection");
        tokio::spawn(async move {
            connection.await.expect("test connection finishes");
        });
        client
    }

    /// Make the waiting step due now, as an early read would.
    async fn make_due(&self, run: Uuid) {
        self.client().await.execute(&format!("UPDATE {}.completion_waits SET not_before=clock_timestamp()-interval '1 second' WHERE run_id=$1",self.namespace),&[&run]).await.unwrap();
        let changed = self
            .client()
            .await
            .execute(
                &format!("UPDATE {}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND step='await' AND state='pending'", self.namespace),
                &[&run],
            )
            .await
            .unwrap();
        assert_eq!(changed, 1, "the waiting step is pending");
    }

    /// Seconds until the waiting step's next read is due.
    async fn due_in(&self, run: Uuid) -> Option<f64> {
        self.client()
            .await
            .query_opt(
                &format!("SELECT EXTRACT(EPOCH FROM next_attempt_at-clock_timestamp())::float8 FROM {}.jobs WHERE run_id=$1 AND step='await' AND state='pending'", self.namespace),
                &[&run],
            )
            .await
            .unwrap()
            .map(|row| row.get(0))
    }

    /// How the wait's next scheduled read relates to its last read, read from
    /// the stored times so the answer does not depend on how long the test took:
    /// (seconds from the last read to the read floor, seconds from the last read
    /// to the next scheduled read, whether that read is no later than the floor
    /// or now).
    async fn schedule_against_last_read(&self, run: Uuid) -> (f64, f64, bool) {
        let row = self
            .client()
            .await
            .query_one(
                &format!("SELECT EXTRACT(EPOCH FROM w.not_before-w.read_at)::float8, EXTRACT(EPOCH FROM j.next_attempt_at-w.read_at)::float8, j.next_attempt_at<=GREATEST(w.not_before,clock_timestamp()) FROM {0}.completion_waits w JOIN {0}.jobs j ON j.run_id=w.run_id AND j.step=w.step WHERE w.run_id=$1 AND w.step='await' AND j.state='pending'", self.namespace),
                &[&run],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    }

    async fn sql(&self, sql: &str, run: Uuid) {
        self.client()
            .await
            .execute(&sql.replace("{schema}", &self.namespace), &[&run])
            .await
            .expect("synthetic test transition");
    }

    async fn kept(&self, run: Uuid) -> Option<Kept> {
        self.client()
            .await
            .query_opt(
                &format!("SELECT last_observation,observed_at,state_since FROM {}.completion_waits WHERE run_id=$1", self.namespace),
                &[&run],
            )
            .await
            .unwrap()
            .map(|row| Kept {
                observation: row.get(0),
                observed_at: row.get(1),
                state_since: row.get(2),
            })
    }

    async fn status(&self, run: Uuid) -> (String, Option<String>, Option<String>) {
        let status = self.store.status(run).await.expect("status");
        (status.state, status.outcome, status.failure_code)
    }

    async fn wait_view(&self, run: Uuid) -> Value {
        let inspection = self.store.inspect(run, "binding-a").await.expect("inspect");
        let waits = serde_json::to_value(&inspection.waits).unwrap();
        assert_eq!(waits.as_array().unwrap().len(), 1, "{waits}");
        waits[0].clone()
    }

    /// Run the worker until it has nothing due.
    async fn drain(&self, worker: &Worker) {
        for _ in 0..16 {
            if !worker.tick().await.expect("worker progress") {
                return;
            }
        }
        panic!("the worker kept finding due work");
    }
}

const PROFILE: &str = "follow-up-reader";
const METADATA: &str = "/v1/registry";
const START: &str = "/v1/actions/correct-address/proposals";
const CITY: &str = "Synthetic city";

fn starter() -> Actor {
    Actor {
        issuer: "urn:example:starter-issuer".into(),
        subject: "verified-starter".into(),
        client_id: "starter-client".into(),
        operator: false,
    }
}

fn response(status: u16, value: Value) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("traceparent", support::TRACE)
        .insert_header("cache-control", "no-store")
        .insert_header("vary", "authorization, accept")
        .set_body_json(value)
}

fn metadata() -> ResponseTemplate {
    response(200, registry_metadata())
}

fn registry_metadata() -> Value {
    json!({
        "id": "facilities", "version": "1", "revision": REVISION,
        "metadataVersion": "2", "recordTypes": [], "operations": [],
        "proposals": {
            "method": "GET", "path": "/v1/proposals", "accessProfiles": [],
            "get": {"method": "GET", "path": "/v1/proposals/{proposal_id}", "accessProfiles": [PROFILE]},
            "actions": [{"actionId": ACTION, "accessProfile": PROFILE,
                "operations": ["get"], "readableInputs": ["city"]}]
        }
    })
}

fn submit_metadata() -> ResponseTemplate {
    response(200, submit_registry())
}

fn submit_registry() -> Value {
    let text = |id: &str, name: &str, max: u32| {
        json!({"id": id, "apiName": name, "required": true, "nullable": false,
            "classification": "internal", "schema": {"type": "string", "minLength": 1, "maxLength": max},
            "fieldType": {"type": "string", "minimumLength": 1, "maximumLength": max}})
    };
    let mut registry = registry_metadata();
    registry["proposals"]["actions"][0]["operations"] = json!(["get", "submit"]);
    registry["actions"] = json!([{
        "id": ACTION, "apiName": "correctAddress", "revision": REVISION, "display": {},
        "route": START, "execution": {"mode": "proposal"}, "inputMode": "fixed",
        "inputs": [
            {"id": "facility", "apiName": "facilityId", "required": true, "nullable": false,
                "classification": "internal", "schema": {"type": "string", "format": "uuid"},
                "fieldType": {"type": "reference", "target": "facility", "onDelete": "restrict"}},
            text("address-line", "addressLine", 240), text("city", "city", 120),
            text("postal-code", "postalCode", 24)
        ],
        "referenceInputs": [{"input": "facility", "apiName": "facilityId", "targetRecordType": "facility"}],
        "requiredConditionKeys": [],
        "resultEffects": [{"effect": "facility-address", "recordType": "facility", "operation": "patch"}],
        "access": {"selectedProfile": PROFILE},
        "routes": {"start": {"method": "POST", "path": START, "operationId": "actions.correct-address.start",
            "requiresIdempotencyKey": true, "inputSchema": "action-correct-address-invoke-input",
            "responseSchema": "action-correct-address-invoke-response"}},
        "bounds": {"maximumTargets": 16, "maximumFieldMutations": 128, "maximumSnapshotBytes": 2097152}
    }]);
    registry
}

/// The same Action in a register whose package changed elsewhere.
fn changed_registry() -> Value {
    let mut registry = submit_registry();
    registry["revision"] = json!(format!("sha256:{}", "d".repeat(64)));
    registry
}

fn draft() -> ResponseTemplate {
    let proposal = json!({
        "id": PROPOSAL, "actionId": ACTION, "actionRevision": REVISION,
        "input": {"city": CITY}, "submissionVersion": 1, "revision": 1,
        "state": "draft", "turn": "party",
        "links": {
            "self": {"method": "GET", "path": format!("/v1/proposals/{PROPOSAL}"),
                "accessProfile": PROFILE, "operation": "get"},
            "submit": {"method": "POST", "path": format!("/v1/proposals/{PROPOSAL}/submit"),
                "accessProfile": PROFILE, "operation": "submit", "ifMatch": "\"proposal-revision-1\""}
        }
    });
    response(201, proposal)
}

fn submitted_proposal() -> Value {
    json!({
        "id": PROPOSAL, "actionId": ACTION, "actionRevision": REVISION,
        "input": {"city": CITY}, "submissionVersion": 1, "revision": 2,
        "state": "submitted", "turn": "official",
        "effectDigest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "links": {"self": {"method": "GET", "path": format!("/v1/proposals/{PROPOSAL}"),
            "accessProfile": PROFILE, "operation": "get"}}
    })
}

fn submitted() -> ResponseTemplate {
    response(200, submitted_proposal())
}

fn applied_response() -> ResponseTemplate {
    let mut proposal = submitted_proposal();
    proposal["state"] = json!("applied");
    proposal["turn"] = json!("nobody");
    proposal["revision"] = json!(4);
    proposal["application"] = json!({
        "applicationId": Uuid::new_v4(), "submissionVersion": 1,
        "effectDigest": proposal["effectDigest"], "resultLinks": []
    });
    response(200, proposal)
}

fn problem(code: BRegProblemCode) -> ResponseTemplate {
    ResponseTemplate::new(code.status())
        .insert_header("traceparent", support::TRACE)
        .insert_header("cache-control", "no-store")
        .set_body_raw(
            json!({"type": format!("https://id.registrystack.org/problems/registry-breg/{}",
                code.code().replace('.', "/")),
                "title": "Refused", "status": code.status(), "code": code.code(),
                "detail": code.detail(), "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"})
            .to_string(),
            "application/problem+json",
        )
}

fn rate_limited() -> ResponseTemplate {
    ResponseTemplate::new(429)
        .insert_header("traceparent", support::TRACE)
        .insert_header("cache-control", "no-store")
        .set_body_raw(
            json!({
                "type": "https://id.registrystack.org/problems/registry-breg/edge/rate-limited",
                "title": "Too many requests",
                "status": 429,
                "code": "edge.rate-limited",
                "detail": "Try again later.",
                "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"
            })
            .to_string(),
            "application/problem+json",
        )
}

/// Compare the wait and its accepted outputs without opening the sealed data.
#[derive(PartialEq)]
struct WaitRecord {
    identity: (String, DateTime<Utc>),
    sealed_outputs: Value,
}

/// Only BReg and the issuer are stubs. The worker recovers its caller from
/// the admitted run and claims each wait independently of the accepted call.
struct ProposalRun {
    h: Harness,
    id: Uuid,
    party: Option<Uuid>,
    runtime: RuntimeConfig,
    worker: Worker,
    issuer: registry_platform_testing::TestAuthorizationServer,
    server: MockServer,
}

impl ProposalRun {
    async fn first_observation(call_as: CallAs) -> Self {
        let mut input = json!({"proposalId": PROPOSAL});
        let (workflow, party) = match call_as {
            CallAs::Service => (project(), None),
            CallAs::Party => {
                let party = Uuid::new_v4();
                input["partyId"] = json!(party);
                (party_project(), Some(party))
            }
        };
        let run = Self::admit(workflow, input, party).await;
        let accepted = run.read("call", 1, metadata(), Some(submitted())).await;
        assert_eq!(accepted.run.step, "await");
        assert_eq!(accepted.waits[0].observations, 0);
        assert!(accepted.waits[0].last_observation.is_none());
        let first = run.observe(submitted(), 1).await;
        let wait = &first.waits[0];
        assert_eq!(wait.observations, 1);
        let last = wait.last_observation.as_ref().expect("first observation");
        assert!(last.proposal == seen("submitted", "official", None));
        assert!(wait.next_observation_at.unwrap() > wait.not_before);
        run
    }

    async fn admit(workflow: Value, input: Value, party: Option<Uuid>) -> Self {
        let h = harness_for(workflow).await;
        let issuer = support::issuer().await;
        let server = MockServer::start().await;
        let runtime = support::config(h.project.path(), &issuer, &server.uri(), &server.uri());
        let adapters = Arc::new(HttpAdapters::new(&runtime).unwrap());
        let binding = runtime.binding_digest_for(&h.definition.workflow).unwrap();
        let id = h
            .store
            .admit_owned(
                &h.definition,
                input,
                &starter(),
                "follow-proposal",
                &binding,
            )
            .await
            .unwrap_or_else(|error| panic!("owned admission failed: {}", error.code));
        let worker = Worker::new(h.store.clone(), adapters);
        Self {
            h,
            id,
            party,
            runtime,
            worker,
            issuer,
            server,
        }
    }

    async fn inspect(&self) -> RunInspection {
        self.h
            .store
            .inspect_runtime_owned(self.id, &self.runtime, &operator())
            .await
            .unwrap()
    }

    async fn observe(&self, proposal: ResponseTemplate, attempt: i16) -> RunInspection {
        self.read("await", attempt, metadata(), Some(proposal))
            .await
    }

    async fn read(
        &self,
        step: &str,
        attempt: i16,
        registry: ResponseTemplate,
        proposal: Option<ResponseTemplate>,
    ) -> RunInspection {
        let before = self.inspect().await;
        let pending = job_at(&before, step);
        assert_eq!(pending.state, "pending");
        assert_eq!(pending.attempt + 1, attempt);
        Mock::given(method("GET"))
            .and(path(METADATA))
            .respond_with(registry)
            .mount(&self.server)
            .await;
        let proposal_path = format!("/v1/proposals/{PROPOSAL}");
        let expect_proposal = proposal.is_some();
        if let Some(answer) = proposal {
            Mock::given(method("GET"))
                .and(path(proposal_path.clone()))
                .respond_with(answer)
                .mount(&self.server)
                .await;
        }
        assert!(self.worker.tick().await.expect("leased read"));
        let requests = self.server.received_requests().await.unwrap();
        if requests.len() != if expect_proposal { 2 } else { 1 } {
            let after = self.inspect().await;
            let job = job_at(&after, step);
            panic!(
                "{step} attempt {attempt} sent {} requests; its job is {} after {} attempts, and the run failed with {:?}",
                requests.len(),
                job.state,
                job.attempt,
                after.run.failure_code
            );
        }
        self.assert_get(&requests[0], METADATA, None);
        if expect_proposal {
            self.assert_get(
                &requests[1],
                &proposal_path,
                self.party.map(|party| {
                    [
                        party.to_string(),
                        starter().subject,
                        self.id.to_string(),
                        step.to_owned(),
                        attempt.to_string(),
                    ]
                }),
            );
        }
        self.server.reset().await;

        let after = self.inspect().await;
        let job = job_at(&after, step);
        if job.state == "pending" {
            assert_eq!(job.generation, pending.generation + 1);
            assert_eq!(job.attempt, 0);
        } else {
            assert_eq!(job.attempt, attempt);
        }
        after
    }

    async fn wait_record(&self) -> WaitRecord {
        let row = self
            .h
            .client()
            .await
            .query_one(
                &format!(
                    "SELECT w.wait_key,w.started_at,r.outputs FROM {0}.completion_waits w
                     JOIN {0}.runs r USING (run_id) WHERE w.run_id=$1",
                    self.h.namespace
                ),
                &[&self.id],
            )
            .await
            .unwrap();
        WaitRecord {
            identity: (row.get(0), row.get(1)),
            sealed_outputs: row.get(2),
        }
    }

    async fn refused_observation(&self) -> RunInspection {
        let before = self.inspect().await;
        let record = self.wait_record().await;
        self.h.make_due(self.id).await;
        let held = self
            .observe(problem(BRegProblemCode::ActingForNotHeld), 1)
            .await;
        self.assert_wait_held(&before, &held, record, "mandate-not-held")
            .await;
        assert!(held.recovery.retry_allowed && held.recovery.reason.is_none());
        let mut expected = before.waits[0].clone();
        expected.observations += 1;
        expected.not_before = held.waits[0].not_before;
        expected.next_observation_at = None;
        assert!(json!(held.waits[0]) == json!(expected));
        held
    }

    async fn assert_wait_held(
        &self,
        before: &RunInspection,
        held: &RunInspection,
        record: WaitRecord,
        code: &str,
    ) {
        assert_eq!(held.run.state, "attention");
        assert_eq!(held.run.step, "await");
        assert_eq!(held.run.failure_code.as_deref(), Some(code));
        assert!(!held.run.uncertain && held.run.next_due_at.is_none());
        assert!(held.run.outcome.is_none() && held.run.output.is_none());
        assert!(self.wait_record().await == record, "no completion output");

        // No refusal, completion or timeout route creates a downstream job.
        assert_eq!(held.steps.len(), 2);
        assert_eq!(job_at(held, "call").state, "delivered");
        assert!(json!(job_at(held, "call")) == json!(job_at(before, "call")));
        let job = job_at(held, "await");
        assert_eq!(job.state, "dead-lettered");
        assert_eq!(job.failure_code.as_deref(), Some(code));
        assert!(!job.uncertain && job.next_due_at.is_none());
        assert_eq!(held.waits.len(), 1);
    }

    async fn assert_idle(&self, held: &RunInspection) {
        assert!(self.h.due_in(self.id).await.is_none());
        assert!(!self.worker.tick().await.unwrap());
        assert!(json!(self.inspect().await) == json!(held));
        assert!(self.server.received_requests().await.unwrap().is_empty());
    }

    async fn retry_same_owned(&self, held: &RunInspection) {
        let operator = operator();
        let definition = self
            .h
            .store
            .definition_owned(self.id, &operator)
            .await
            .unwrap();
        let binding = self
            .runtime
            .binding_digest_for(&definition.workflow)
            .unwrap();
        assert!(binding == held.run.binding_digest);
        let reason = CoordinatorReason {
            reason_code: CoordinatorReasonCode::ReceiverRecovered,
            operator_reference: None,
        };
        self.h
            .store
            .retry_same_owned(self.id, &binding, &operator, &reason)
            .await
            .expect("operator retries the held step");
    }

    async fn retry_same(&self, held: &RunInspection) {
        let record = self.wait_record().await;
        self.retry_same_owned(held).await;
        let replay = self.inspect().await;
        assert!(self.wait_record().await == record);
        let pending = job_at(&replay, "await");
        assert_eq!(pending.state, "pending");
        assert_eq!(pending.generation, job_at(held, "await").generation + 1);
        assert_eq!(pending.attempt, 0);
        assert!(json!(job_at(&replay, "call")) == json!(job_at(held, "call")));
        let mut expected = held.waits[0].clone();
        expected.next_observation_at = pending.next_due_at;
        assert!(json!(replay.waits[0]) == json!(expected));

        // Replay may enqueue immediately. The floor still gates the next read.
        self.h.drain(&self.worker).await;
        let paused = self.inspect().await;
        let next = paused.waits[0].next_observation_at.unwrap();
        assert!(next >= expected.not_before);
        expected.next_observation_at = Some(next);
        assert!(json!(paused.waits[0]) == json!(expected));
        assert!(self.server.received_requests().await.unwrap().is_empty());
    }

    fn assert_get(&self, request: &Request, path: &str, statement: Option<[String; 5]>) {
        assert!(request.method == "GET" && request.url.path() == path);
        assert!(request.url.query() == Some(format!("accessProfile={PROFILE}").as_str()));
        let headers = &request.headers;
        assert!(!headers.contains_key("txn-token"));
        let operator = operator();
        let starter = starter();
        for value in headers.values() {
            let value = value.to_str().expect("ASCII headers");
            assert!(!value.contains(&operator.subject) && !value.contains(&operator.client_id));
            assert!(!value.contains(&operator.issuer) && !value.contains(&starter.issuer));
        }
        assert_eq!(headers.get_all("authorization").iter().count(), 1);
        let token = headers["authorization"]
            .to_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        let payload = URL_SAFE_NO_PAD
            .decode(token.split('.').nth(1).unwrap())
            .unwrap_or_else(|_| panic!("invalid service token encoding"));
        let claims: Value =
            serde_json::from_slice(&payload).unwrap_or_else(|_| panic!("invalid service claims"));
        assert!(claims["iss"] == self.issuer.issuer());
        assert!(claims["sub"] == "coordinator-reader");
        assert!(claims["client_id"] == "application-reader");
        for (index, name) in [
            "registry-acting-for",
            "registry-acting-for-actor",
            "registry-run-id",
            "registry-run-step",
            "registry-run-attempt",
        ]
        .into_iter()
        .enumerate()
        {
            let expected = statement.as_ref().map(|values| values[index].as_bytes());
            assert!(
                headers
                    .get_all(name)
                    .iter()
                    .map(|value| value.as_bytes())
                    .eq(expected),
                "unexpected {name} on BReg read"
            );
        }
    }
}

fn job_at<'a>(inspection: &'a RunInspection, step: &str) -> &'a StepStatus {
    inspection
        .steps
        .iter()
        .find(|job| job.step == step)
        .unwrap()
}

async fn submit_run(mut workflow: Value, party: Option<Uuid>) -> ProposalRun {
    workflow["operations"]["follow"]["uses"] = json!("breg.submit-proposal/v1");
    let flow = &mut workflow["workflow"];
    flow["steps"]["decide"]["cases"]["returned"] = json!("returned");
    flow["steps"]["returned"] = json!({"type": "finish", "outcome": "returned"});
    flow["outcomes"]["returned"] = json!({"type": "null"});
    let mut input = json!({"input": {"facilityId": Uuid::new_v4(), "addressLine": "Synthetic street",
        "city": CITY, "postalCode": "12345"}});
    if let Some(party) = party {
        flow["input"] = json!({
            "type": "object", "additionalProperties": false, "required": ["partyId", "submission"],
            "properties": {
                "partyId": {"type": "string", "format": "uuid"},
                "submission": {"operationInput": "follow"}
            }
        });
        flow["steps"]["call"]["input"] = json!({"type": "input", "path": "/submission"});
        input = json!({"partyId": party, "submission": input});
    }
    ProposalRun::admit(workflow, input, party).await
}

impl ProposalRun {
    async fn refuse_write(&self, accepted_start: bool, refusal: impl wiremock::Respond + 'static) {
        Mock::given(method("GET"))
            .and(path(METADATA))
            .respond_with(submit_metadata())
            .mount(&self.server)
            .await;
        let target = if accepted_start {
            Mock::given(method("POST"))
                .and(path(START))
                .respond_with(draft())
                .mount(&self.server)
                .await;
            format!("/v1/proposals/{PROPOSAL}/submit")
        } else {
            START.to_owned()
        };
        Mock::given(method("POST"))
            .and(path(target))
            .respond_with(refusal)
            .mount(&self.server)
            .await;
    }

    /// Where this run sent something other than a read.
    async fn sent_to(&self) -> Vec<String> {
        let requests = self.server.received_requests().await.unwrap();
        requests
            .iter()
            .filter(|request| request.method != "GET")
            .map(|request| request.url.path().to_owned())
            .collect()
    }

    async fn assert_submit_writes(&self, accepted_start: bool) -> Vec<HeaderValue> {
        let requests = self.server.received_requests().await.unwrap();
        let mut writes = requests.iter().filter(|request| request.method != "GET");
        let start = writes.next().expect("start request");
        assert!(start.method == "POST" && start.url.path() == START);
        if accepted_start {
            let transition = writes.next().expect("submit request");
            let submit = format!("/v1/proposals/{PROPOSAL}/submit");
            assert!(transition.method == "POST" && transition.url.path() == submit);
        }
        assert!(writes.next().is_none(), "no cleanup or fallback write");
        let mut keys = Vec::new();
        for request in &requests {
            if request.method == "GET" {
                assert!(request.url.path() == METADATA);
                continue;
            }
            if let Some(party) = self.party {
                assert!(request.headers["registry-acting-for"] == party.to_string());
                assert!(request.headers["registry-acting-for-actor"] == starter().subject);
            }
            let mut values = request.headers.get_all("idempotency-key").iter();
            keys.push(values.next().expect("keyed write").clone());
            assert!(values.next().is_none(), "one key per write");
        }
        keys
    }

    async fn replace_snapshot(&self, snapshot: &str) {
        use registry_platform_crypto::sealed_value::{seal, Context};

        let envelope = seal(
            &[0x11; 32],
            &Context {
                domain: "registry-coordinator/state/v1",
                scope: &[&self.h.namespace, &self.id.to_string(), "snapshot", ""],
                key_version: 1,
            },
            &serde_json::to_vec(snapshot).unwrap(),
        )
        .unwrap();
        let sealed = json!({"sealedCoordinatorV1": base64::engine::general_purpose::STANDARD.encode(envelope)});
        let changed = self
            .h
            .client()
            .await
            .execute(
                &format!(
                    "UPDATE {}.runs SET snapshot=$2 WHERE run_id=$1",
                    self.h.namespace
                ),
                &[&self.id, &sealed],
            )
            .await
            .unwrap();
        assert_eq!(changed, 1);
    }

    // Failed and cancelled runs expose no terminal output. Check exactly what
    // the worker checkpointed for the call without printing any stored data.
    async fn assert_step_outputs(&self, expected: Value) {
        use registry_platform_crypto::sealed_value::{open, Context};

        let sealed: Value = self
            .h
            .client()
            .await
            .query_one(
                &format!(
                    "SELECT outputs FROM {}.runs WHERE run_id=$1",
                    self.h.namespace
                ),
                &[&self.id],
            )
            .await
            .unwrap()
            .get(0);
        let envelope = base64::engine::general_purpose::STANDARD
            .decode(sealed["sealedCoordinatorV1"].as_str().unwrap())
            .unwrap();
        let bytes = open(
            &[0x11; 32],
            &Context {
                domain: "registry-coordinator/state/v1",
                scope: &[&self.h.namespace, &self.id.to_string(), "outputs", ""],
                key_version: 1,
            },
            &envelope,
        )
        .unwrap();
        assert!(serde_json::from_slice::<Value>(&bytes).unwrap() == expected);
    }

    async fn cancel_status(&self) -> RunStatus {
        let reason = CoordinatorReason {
            reason_code: CoordinatorReasonCode::RequestWithdrawn,
            operator_reference: None,
        };
        self.h
            .store
            .cancel_owned(self.id, &operator(), &reason)
            .await
            .unwrap()
    }

    async fn cancel(&self) -> String {
        let status = self.cancel_status().await;
        assert!(status.cancel_requested);
        status.state
    }

    async fn restart(&mut self) {
        let store = connect(&self.h.url, &self.h.namespace).await;
        let worker = Worker::new(
            store.clone(),
            Arc::new(HttpAdapters::new(&self.runtime).unwrap()),
        );
        self.worker = worker;
        self.h.store = store;
    }

    async fn inspect_after_restart(self) -> RunInspection {
        self.issuer.stop().await;
        drop(self.worker);
        drop(self.h.store);
        Store::connect(&self.h.url, &self.h.namespace)
            .await
            .unwrap()
            .inspect_runtime_owned(self.id, &self.runtime, &operator())
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn a_service_submit_refusal_preserves_the_accepted_draft_effect_after_restart() {
    for accepted_start in [false, true] {
        let run = submit_run(project(), None).await;
        run.refuse_write(
            accepted_start,
            problem(BRegProblemCode::ProfileNotAuthorized),
        )
        .await;

        let client = run.h.client().await;
        let schema = run.h.namespace.clone();
        let empty_outputs: Value = client
            .query_one(
                &format!("SELECT outputs FROM {schema}.runs WHERE run_id=$1"),
                &[&run.id],
            )
            .await
            .unwrap()
            .get(0);
        run.h.drain(&run.worker).await;
        run.assert_submit_writes(accepted_start).await;
        let id = run.id;
        let inspected = run.inspect_after_restart().await;
        assert_eq!(inspected.run.state, "failed");
        assert_eq!(
            inspected.run.failure_code.as_deref(),
            Some("product-forbidden")
        );
        // The sealed outputs remain empty and neither row carries the draft identifier.
        let no_draft_id: bool = client
            .query_one(
                &format!(
                    "SELECT r.outputs=$2 AND r.terminal_output IS NULL
                       AND strpos(jsonb_build_array(r,j)::text,$3)=0
                     FROM {schema}.runs r JOIN {schema}.jobs j USING (run_id) WHERE r.run_id=$1"
                ),
                &[&id, &empty_outputs, &PROPOSAL],
            )
            .await
            .unwrap()
            .get(0);
        assert!(no_draft_id, "the failed call retained draft data");
        assert_draft_effect(&inspected, accepted_start);
    }
}

#[tokio::test]
async fn retry_keeps_an_accepted_draft_but_uncertainty_takes_precedence() {
    let run = submit_run(project(), None).await;
    for (accepted_start, refusal) in [
        (true, BRegProblemCode::ProfileNotAuthorized),
        (false, BRegProblemCode::ProfileNotAuthorized),
        (false, BRegProblemCode::IdempotencyExpired),
    ] {
        if !accepted_start {
            let failed = run.inspect().await;
            assert_eq!(failed.run.state, "failed");
            assert_draft_effect(&failed, true);
            run.h
                .store
                .retry_same(run.id, &failed.run.binding_digest)
                .await
                .unwrap();
            assert_draft_effect(&run.inspect().await, true);
        }
        run.refuse_write(accepted_start, problem(refusal)).await;
        run.h.drain(&run.worker).await;
        run.assert_submit_writes(accepted_start).await;
        run.server.reset().await;
    }
    let held = run.inspect_after_restart().await;
    assert_unknown_submit(&held, "receipt-expired");
}

/// An accepted draft is an effect without a doubt. Another caller would start a
/// second one, so the submit does not go again.
#[tokio::test]
async fn a_submit_with_an_accepted_draft_goes_again_only_as_its_first_caller() {
    let run = submit_run(project(), None).await;
    let refusal = problem(BRegProblemCode::ProfileNotAuthorized);
    run.refuse_write(true, refusal).await;
    run.h.drain(&run.worker).await;
    assert_draft_effect(&run.inspect().await, true);

    let client = run.h.client().await;
    let namespace = &run.h.namespace;
    let mut record = sent_record::sent_record(&client, namespace, run.id, "call")
        .await
        .expect("a record of the send");
    assert!(record["caller"].is_string());
    record["caller"] = json!("another caller");
    sent_record::replace_sent_record(&client, namespace, run.id, "call", &record).await;
    let sent = run.sent_to().await;
    run.h
        .store
        .retry_same(run.id, &run.inspect().await.run.binding_digest)
        .await
        .unwrap();
    run.h.drain(&run.worker).await;

    let held = run.inspect().await;
    assert_eq!(held.run.state, "attention");
    assert_eq!(held.run.failure_code.as_deref(), Some("caller-changed"));
    assert_draft_effect(&held, true);
    assert_eq!(run.sent_to().await, sent);

    // Somebody looked for the draft in the register and says so.
    let expected = ExpectedRetry {
        step: "call".into(),
        generation: held.steps[0].generation,
        code: Some("caller-changed".into()),
    };
    let binding = &held.run.binding_digest;
    let looked = CoordinatorReason {
        reason_code: CoordinatorReasonCode::ReceiverRecovered,
        operator_reference: None,
    };
    run.h
        .store
        .retry_same_owned_if(run.id, binding, &operator(), &looked, Some(&expected))
        .await
        .unwrap();
    // The worker is killed before the mark. The same retry goes on by itself,
    // so the name still counts.
    run.h
        .sql(
            "UPDATE {schema}.jobs SET state='leased',attempt=1,next_attempt_at=NULL,attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second',lease_token=gen_random_uuid() WHERE run_id=$1 AND step='call'",
            run.id,
        )
        .await;
    run.h.drain(&run.worker).await;
    assert_eq!(run.sent_to().await, sent);
    run.h
        .sql(
            "UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND state='pending'",
            run.id,
        )
        .await;
    run.h.drain(&run.worker).await;
    assert_eq!(run.sent_to().await, [&sent[..], &sent[..]].concat());
}

fn assert_unknown_submit(held: &RunInspection, code: &str) {
    assert_eq!(held.run.state, "attention");
    assert_eq!(held.run.step, "call");
    assert_eq!(held.run.failure_code.as_deref(), Some(code));
    assert!(held.run.uncertain && held.run.next_due_at.is_none());
    assert!(held.run.outcome.is_none() && held.run.output.is_none());
    assert_eq!(held.steps.len(), 1, "no successor on either route");
    assert!(held.waits.is_empty());
    let [effect] = held.effects.as_slice() else {
        panic!("one uncertain submit");
    };
    assert_eq!(effect.step, "call");
    assert!(matches!(effect.state, EffectState::Unknown));
}

fn assert_draft_effect(inspected: &RunInspection, accepted_start: bool) {
    assert!(!inspected.run.uncertain);
    assert!(!json!(inspected).to_string().contains(PROPOSAL));
    if accepted_start {
        let [effect] = inspected.effects.as_slice() else {
            panic!("the accepted draft must survive a refused submit and restart");
        };
        assert_eq!(effect.step, "call");
        assert!(matches!(effect.state, EffectState::Accepted));
    } else {
        assert!(
            inspected.effects.is_empty(),
            "a refused start has no effect"
        );
    }
}

async fn routed_party_submit() -> ProposalRun {
    let mut project = party_project();
    let flow = &mut project["workflow"];
    // Return the entire step output so an additional member cannot go unnoticed.
    flow["steps"]["refused"]["output"] = json!({"type": "step", "step": "call"});
    flow["outcomes"]["refused"] = json!({"type": "object"});
    submit_run(project, Some(Uuid::new_v4())).await
}

async fn assert_routed_refusal(accepted_start: bool) {
    let run = routed_party_submit().await;
    run.refuse_write(accepted_start, problem(BRegProblemCode::ActingForNotHeld))
        .await;
    run.h.drain(&run.worker).await;
    run.assert_submit_writes(accepted_start).await;
    for inspected in [run.inspect().await, run.inspect_after_restart().await] {
        assert_eq!(inspected.run.state, "finished");
        assert_eq!(inspected.run.outcome.as_deref(), Some("refused"));
        assert!(inspected.run.failure_code.is_none());
        assert!(inspected.run.output == Some(json!({"refusalCode": "mandate-not-held"})));
        assert_draft_effect(&inspected, accepted_start);
    }
}

#[tokio::test]
async fn a_submit_refused_after_an_accepted_start_follows_the_route_and_keeps_its_effect() {
    assert_routed_refusal(true).await;
}

#[tokio::test]
async fn an_unrouted_submit_refusal_after_an_accepted_start_fails_the_run_and_keeps_its_effect() {
    assert_unrouted_refusal(true).await;
}

#[tokio::test]
async fn unrouted_mandate_not_held_fails_the_run_with_that_code() {
    assert_unrouted_refusal(false).await;
}

async fn assert_unrouted_refusal(accepted_start: bool) {
    let mut project = party_project();
    let flow = &mut project["workflow"];
    flow["steps"]["call"]
        .as_object_mut()
        .unwrap()
        .remove("onDeclaredRefusal");
    flow["steps"].as_object_mut().unwrap().remove("refused");
    flow["outcomes"].as_object_mut().unwrap().remove("refused");
    let run = submit_run(project, Some(Uuid::new_v4())).await;
    run.refuse_write(accepted_start, problem(BRegProblemCode::ActingForNotHeld))
        .await;
    run.h.drain(&run.worker).await;
    run.assert_submit_writes(accepted_start).await;
    run.assert_step_outputs(json!({})).await;
    let party = run.party.unwrap();
    for inspected in [run.inspect().await, run.inspect_after_restart().await] {
        assert_eq!(inspected.run.state, "failed");
        assert_eq!(inspected.run.step, "call");
        assert_eq!(
            inspected.run.failure_code.as_deref(),
            Some("mandate-not-held")
        );
        assert!(inspected.run.outcome.is_none() && inspected.run.output.is_none());
        assert_draft_effect(&inspected, accepted_start);
        assert_private_data_absent(&inspected, party);
    }
}

#[tokio::test]
async fn mandate_refusal_on_owned_retry_keeps_an_unknown_submit_held() {
    assert_mandate_refusal_after_doubt(true).await;
}

#[tokio::test]
async fn mandate_refusal_on_automatic_retry_keeps_an_unknown_submit_held() {
    assert_mandate_refusal_after_doubt(false).await;
}

async fn assert_mandate_refusal_after_doubt(last_attempt: bool) {
    let run = routed_party_submit().await;
    if last_attempt {
        run.h.sql(
            "UPDATE {schema}.jobs SET attempt=9 WHERE run_id=$1 AND step='call' AND state='pending'",
            run.id,
        ).await;
    }
    // The draft was accepted, but the submit receipt cannot be decoded.
    run.refuse_write(true, response(200, json!({}))).await;
    run.h.drain(&run.worker).await;
    let keys = run.assert_submit_writes(true).await;
    let lost = run.inspect().await;
    run.server.reset().await;
    if last_attempt {
        assert_unknown_submit(&lost, "transport-uncertain");
        assert!(lost.recovery.retry_allowed);
        run.retry_same_owned(&lost).await;
    } else {
        assert_eq!(lost.run.state, "running");
        assert!(lost.run.uncertain && lost.run.next_due_at.is_some());
        assert_eq!(
            lost.run.failure_code.as_deref(),
            Some("transport-uncertain")
        );
        run.h.sql(
            "UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND state='pending'",
            run.id,
        ).await;
    }
    run.refuse_write(true, problem(BRegProblemCode::ActingForNotHeld))
        .await;
    run.h.drain(&run.worker).await;
    let replay_keys = run.assert_submit_writes(true).await;
    assert!(replay_keys == keys, "replay both original keys");
    run.assert_step_outputs(json!({})).await;
    let party = run.party.unwrap();
    for inspected in [run.inspect().await, run.inspect_after_restart().await] {
        assert_unknown_submit(&inspected, "refused-after-doubt");
        assert_private_data_absent(&inspected, party);
    }
}

#[tokio::test]
async fn cancellation_after_a_service_submit_refusal_counts_an_accepted_draft() {
    for (accepted_start, expected) in [(false, "cancelled"), (true, "cancelled-after-effect")] {
        let run = submit_run(project(), None).await;
        run.refuse_write(
            accepted_start,
            problem(BRegProblemCode::ProfileNotAuthorized),
        )
        .await;
        run.h.drain(&run.worker).await;
        let failed = run.inspect().await;
        assert_eq!(failed.run.state, "failed");
        assert_eq!(
            failed.run.failure_code.as_deref(),
            Some("product-forbidden")
        );
        assert_draft_effect(&failed, accepted_start);

        assert_eq!(run.cancel().await, expected);
        run.assert_submit_writes(accepted_start).await;
        run.assert_step_outputs(json!({})).await;
        let inspected = run.inspect_after_restart().await;
        assert_eq!(inspected.run.state, expected);
        assert_draft_effect(&inspected, accepted_start);
    }
}

/// The register took the draft and put the submission off. Then its package
/// changed. The step is certain, and its draft is still in the register.
#[tokio::test]
async fn a_submit_held_by_a_changed_register_keeps_its_accepted_draft() {
    let run = submit_run(project(), None).await;
    run.refuse_write(true, rate_limited()).await;
    assert!(run.worker.tick().await.unwrap());
    let waiting = run.inspect().await;
    assert_eq!(job_at(&waiting, "call").state, "pending");
    run.assert_submit_writes(true).await;
    run.server.reset().await;

    Mock::given(method("GET"))
        .and(path(METADATA))
        .respond_with(response(200, changed_registry()))
        .mount(&run.server)
        .await;
    run.h
        .sql(
            "UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND state='pending'",
            run.id,
        )
        .await;
    assert!(run.worker.tick().await.unwrap());
    let held = run.inspect().await;
    assert_eq!(held.run.state, "attention");
    assert_eq!(
        held.run.failure_code.as_deref(),
        Some("prepared-command-mismatch")
    );
    assert!(job_at(&held, "call").command_prepared);
    assert_draft_effect(&held, true);
    assert!(run.sent_to().await.is_empty(), "nothing is sent again");

    assert_eq!(run.cancel().await, "cancelled-after-effect");
    assert_draft_effect(&run.inspect_after_restart().await, true);
}

/// A run that starts a Proposal and cancels it at once.
async fn run_that_cancels() -> ProposalRun {
    let mut workflow = project();
    workflow["operations"]["follow"]["uses"] = json!("breg.start-proposal/v1");
    workflow["operations"]["withdraw"] = json!({"uses": "breg.cancel-proposal/v1",
        "connection": "applications", "action": {"contract": "facilities", "id": ACTION}});
    workflow["workflow"]["steps"] = json!({
        "call": {"type": "call", "operation": "follow", "input": {"type": "input"}, "next": "withdraw"},
        "withdraw": {"type": "call", "operation": "withdraw", "input": {"type": "fields",
            "fields": {"proposalId": {"type": "step", "step": "call", "path": "/proposalId"}}},
            "next": "late"},
        "late": {"type": "finish", "outcome": "late"}
    });
    workflow["workflow"]["outcomes"] = json!({"late": {"type": "null"}});
    let input = json!({"input": {"facilityId": Uuid::new_v4(), "addressLine": "Synthetic street",
        "city": CITY, "postalCode": "12345"}});
    ProposalRun::admit(workflow, input, None).await
}

/// The Proposal moves on in the register between the saved cancellation and its
/// request. The run waits and sends nothing. While the Proposal is still open,
/// somebody can cancel it there, and the same step then goes on under any
/// package of the register.
#[tokio::test]
async fn the_cancellation_of_a_proposal_that_moved_on_holds_the_run() {
    for (moved_on, still_open) in [
        (terminal_or_rebased(1, "applied"), false),
        (terminal_or_rebased(1, "rejected"), false),
        (terminal_or_rebased(2, "submitted"), true),
    ] {
        let run = run_that_cancels().await;
        let proposal = format!("/v1/proposals/{PROPOSAL}");
        let mut registry = submit_registry();
        registry["proposals"]["actions"][0]["operations"] = json!(["get", "submit", "cancel"]);
        let mut open = submitted_proposal();
        open["links"]["cancel"] = json!({"method": "POST", "path": format!("{proposal}/cancel"),
            "accessProfile": PROFILE, "operation": "cancel", "ifMatch": "\"proposal-revision-2\""});
        Mock::given(method("GET"))
            .and(path(METADATA))
            .respond_with(response(200, registry))
            .mount(&run.server)
            .await;
        Mock::given(method("POST"))
            .and(path(START))
            .respond_with(draft())
            .mount(&run.server)
            .await;
        Mock::given(method("GET"))
            .and(path(proposal.clone()))
            .respond_with(response(200, open))
            .up_to_n_times(1)
            .mount(&run.server)
            .await;
        Mock::given(method("GET"))
            .and(path(proposal.clone()))
            .respond_with(moved_on)
            .mount(&run.server)
            .await;
        assert!(run.worker.tick().await.unwrap(), "the Proposal starts");
        assert!(run.worker.tick().await.unwrap(), "its cancellation");
        let held = run.inspect().await;
        assert_eq!(held.run.step, "withdraw");
        assert_eq!(held.run.state, "attention");
        assert_eq!(
            held.run.failure_code.as_deref(),
            Some("prepared-command-mismatch")
        );
        assert!(!held.run.uncertain);
        assert_eq!(run.sent_to().await, [START], "no cancellation is sent");
        run.server.reset().await;

        if !still_open {
            // The state speaks of this step only. The effects name the Proposal
            // that an earlier step opened.
            assert_eq!(run.cancel().await, "cancelled");
            assert_draft_effect(&run.inspect_after_restart().await, true);
            continue;
        }
        Mock::given(method("GET"))
            .and(path(METADATA))
            .respond_with(response(200, changed_registry()))
            .mount(&run.server)
            .await;
        Mock::given(method("GET"))
            .and(path(proposal))
            .respond_with(terminal_or_rebased(2, "cancelled"))
            .mount(&run.server)
            .await;
        run.retry_same_owned(&held).await;
        run.h.drain(&run.worker).await;
        let finished = run.inspect().await;
        assert_eq!(finished.run.state, "finished");
        assert_eq!(finished.run.outcome.as_deref(), Some("late"));
        assert!(run.sent_to().await.is_empty());
    }
}

/// Nothing withdraws the Proposal of a run whose definition cannot be read.
/// The operator who cancels it still sees which Proposal stays open.
#[tokio::test]
async fn a_cancelled_held_run_lists_the_proposal_that_it_left_open() {
    for submitted_proposal in [true, false] {
        let run = if submitted_proposal {
            accepted_service_follow(Operation::SubmitProposal).await
        } else {
            let run = submit_run(project(), None).await;
            run.refuse_write(true, problem(BRegProblemCode::ProfileNotAuthorized))
                .await;
            run.h.drain(&run.worker).await;
            run
        };
        let mut snapshot: Value =
            serde_json::from_str(&run.h.definition.snapshot().unwrap()).unwrap();
        snapshot["interpreterAbi"] = json!("unsupported-interpreter-abi");
        run.replace_snapshot(&snapshot.to_string()).await;
        run.h
            .sql(
                "UPDATE {schema}.runs SET hold_code='definition-refused',held_at=clock_timestamp() WHERE run_id=$1",
                run.id,
            )
            .await;
        let held = run.inspect().await;
        assert_eq!(held.run.failure_code.as_deref(), Some("definition-refused"));
        assert_draft_effect(&held, true);

        assert_eq!(run.cancel().await, "cancelled-after-effect");
        assert_draft_effect(&run.inspect_after_restart().await, true);
    }
}

#[tokio::test]
async fn cancelling_the_pending_refusal_route_counts_the_earlier_accepted_draft() {
    let run = routed_party_submit().await;
    run.refuse_write(true, problem(BRegProblemCode::ActingForNotHeld))
        .await;
    assert!(run.worker.tick().await.unwrap());
    let pending = run.inspect().await;
    assert_eq!(pending.run.step, "refused");
    assert_eq!(job_at(&pending, "refused").state, "pending");
    assert_draft_effect(&pending, true);

    assert_eq!(run.cancel().await, "cancelled-after-effect");
    assert!(!run.worker.tick().await.unwrap());
    run.assert_submit_writes(true).await;
    run.assert_step_outputs(json!({"call": {"refusalCode": "mandate-not-held"}}))
        .await;
    let inspected = run.inspect_after_restart().await;
    assert_eq!(inspected.run.state, "cancelled-after-effect");
    assert_draft_effect(&inspected, true);
}

async fn cancel_during_write(
    run: &ProposalRun,
    accepted_start: bool,
    response: ResponseTemplate,
) -> RunStatus {
    use std::sync::mpsc;
    use tokio::sync::Notify;

    let entered = Arc::new(Notify::new());
    let received = entered.clone();
    let (release, wait) = mpsc::channel();
    let wait = Mutex::new(wait);
    // Wiremock serves on its own thread. Hold only the refused response until
    // the operator's cancellation commits while the call is still leased.
    run.refuse_write(accepted_start, move |_: &Request| {
        received.notify_one();
        wait.lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .expect("cancellation releases the refusal");
        response.clone()
    })
    .await;
    let cancel = async {
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("the worker reaches the refused write");
        let pending = run.cancel_status().await;
        release.send(()).unwrap();
        pending
    };
    let (tick, pending) = tokio::join!(run.worker.tick(), cancel);
    assert!(tick.expect("the leased call completes"));
    pending
}

async fn cancel_during_refusal(run: ProposalRun, accepted_start: bool) -> RunInspection {
    let refusal = if run.party.is_some() {
        BRegProblemCode::ActingForNotHeld
    } else {
        BRegProblemCode::ProfileNotAuthorized
    };
    let pending = cancel_during_write(&run, accepted_start, problem(refusal)).await;
    assert!(pending.cancel_requested);
    assert_eq!(pending.state, "attention");
    assert!(!run.worker.tick().await.unwrap(), "no refusal successor");
    run.assert_submit_writes(accepted_start).await;
    if run.party.is_some() {
        run.assert_step_outputs(json!({"call": {"refusalCode": "mandate-not-held"}}))
            .await;
    } else {
        run.assert_step_outputs(json!({})).await;
    }
    let inspected = run.inspect_after_restart().await;
    assert_eq!(inspected.run.step, "call");
    assert!(inspected.run.outcome.is_none() && inspected.run.output.is_none());
    inspected
}

#[tokio::test]
async fn cancellation_racing_a_service_submit_refusal_counts_an_accepted_draft() {
    for (accepted_start, expected) in [(false, "cancelled"), (true, "cancelled-after-effect")] {
        let inspected =
            cancel_during_refusal(submit_run(project(), None).await, accepted_start).await;
        assert_eq!(inspected.run.state, expected);
        assert_draft_effect(&inspected, accepted_start);
    }
}

#[tokio::test]
async fn a_cancel_racing_a_submit_refused_after_an_accepted_start_is_cancelled_after_effect() {
    let inspected = cancel_during_refusal(routed_party_submit().await, true).await;
    assert_eq!(inspected.run.state, "cancelled-after-effect");
    assert_draft_effect(&inspected, true);
}

#[tokio::test]
async fn a_refused_start_still_completes_without_effect() {
    assert_routed_refusal(false).await;
    let inspected = cancel_during_refusal(routed_party_submit().await, false).await;
    assert_eq!(inspected.run.state, "cancelled");
    assert_draft_effect(&inspected, false);
}

#[tokio::test]
async fn cancellation_racing_a_retryable_submit_failure_cancels_the_pending_retry() {
    for on_cancel in [false, true] {
        let mut workflow = project();
        if on_cancel {
            workflow["workflow"]["steps"]["await"]["onCancel"] = json!("cancelled");
        }
        let run = submit_run(workflow, None).await;
        let pending = cancel_during_write(&run, true, rate_limited()).await;
        if on_cancel {
            assert_eq!(pending.state, "running");
            assert!(!pending.cancel_requested && pending.authored_cancel_requested);
        } else {
            assert_eq!(pending.state, "attention");
            assert!(pending.cancel_requested && !pending.authored_cancel_requested);
        }
        assert!(!run.worker.tick().await.unwrap(), "no retry or successor");
        run.assert_submit_writes(true).await;
        run.assert_step_outputs(json!({})).await;
        let binding = run.inspect().await.run.binding_digest;
        let retry_err = run
            .h
            .store
            .retry_same(run.id, &binding)
            .await
            .expect_err("cancelled-after-effect run cannot be replayed");
        assert_eq!(retry_err.code, "retry-refused");
        let inspected = run.inspect_after_restart().await;
        assert_eq!(inspected.run.state, "cancelled-after-effect");
        assert_eq!(inspected.run.step, "call");
        assert_eq!(inspected.run.failure_code.as_deref(), Some("rate-limited"));
        assert!(inspected.run.cancel_requested && !inspected.run.authored_cancel_requested);
        assert!(inspected.run.next_due_at.is_none());
        assert!(inspected.run.outcome.is_none() && inspected.run.output.is_none());
        assert_eq!(inspected.steps.len(), 1);
        let call = job_at(&inspected, "call");
        assert_eq!(call.state, "cancelled");
        assert!(call.next_due_at.is_none());
        assert!(!call.uncertain);
        assert!(inspected.waits.is_empty());
        assert!(!inspected.recovery.retry_allowed);
        assert_eq!(inspected.recovery.reason, Some(RetryBlockReason::Cancelled));
        assert_draft_effect(&inspected, true);
    }
}

#[tokio::test]
async fn scheduled_party_proposal_reads_use_the_current_wait_lease() {
    let run = ProposalRun::first_observation(CallAs::Party).await;
    // Simulate a previous claim of this generation. The accepted call and
    // the first observation both used attempt one.
    run.h
        .sql(
            "UPDATE {schema}.jobs SET attempt=1 WHERE run_id=$1 AND step='await' AND state='pending'",
            run.id,
        )
        .await;
    for attempt in [2, 1] {
        run.h.make_due(run.id).await;
        let next = run.observe(submitted(), attempt).await;
        assert_eq!(next.run.state, "running");
        assert!(next.waits[0].next_observation_at.is_some());
    }
    run.issuer.stop().await;
}

#[tokio::test]
async fn scheduled_service_proposal_reads_carry_no_statement() {
    let run = ProposalRun::first_observation(CallAs::Service).await;
    run.h.make_due(run.id).await;
    let next = run.observe(submitted(), 1).await;
    assert_eq!(next.waits[0].observations, 2);
    run.issuer.stop().await;
}

#[tokio::test]
async fn check_now_reads_the_proposal_with_the_sealed_pair_after_the_floor() {
    let run = ProposalRun::first_observation(CallAs::Party).await;
    let before = run.inspect().await;
    let wait = &before.waits[0];
    let answer = run
        .h
        .store
        .check_now_owned(run.id, "await", &operator())
        .await
        .unwrap();
    let advanced = run.inspect().await;
    let early = &advanced.waits[0];
    assert_eq!(answer.observations, wait.observations);
    assert_eq!(answer.observation_limit, wait.observation_limit);
    let mut expected = wait.clone();
    expected.next_observation_at = answer.next_observation_at;
    assert!(json!(early) == json!(expected), "only the schedule changes");
    assert!(early.next_observation_at < wait.next_observation_at);
    let (floor, next, at_floor_or_now) = run.h.schedule_against_last_read(run.id).await;
    assert!(next >= floor && at_floor_or_now);
    assert!(!run.worker.tick().await.unwrap());
    assert!(run.server.received_requests().await.unwrap().is_empty());

    run.h.make_due(run.id).await;
    let after = run.observe(submitted(), 1).await;
    let read = &after.waits[0];
    assert_eq!(read.observations, wait.observations + 1);
    assert_eq!(read.observation_limit, wait.observation_limit);
    assert!(read.timeout_at == wait.timeout_at);
    assert!(read.next_observation_at.unwrap() > read.not_before);
    run.issuer.stop().await;
}

#[tokio::test]
async fn a_register_fault_on_a_party_observation_keeps_the_wait_pending() {
    let run = ProposalRun::first_observation(CallAs::Party).await;
    let before = run.inspect().await;
    run.h.make_due(run.id).await;
    let after = run
        .observe(problem(BRegProblemCode::ServiceUnavailable), 1)
        .await;
    assert_eq!(after.run.state, "running");
    assert_eq!(after.run.step, "await");
    assert_eq!(after.waits[0].observations, 2);
    assert!(after.waits[0].next_observation_at.is_some());
    assert!(json!(after.waits[0].last_observation) == json!(before.waits[0].last_observation));
    run.issuer.stop().await;
}

#[tokio::test]
async fn other_forbidden_answers_on_a_party_observation_stay_proposal_unreadable() {
    for (registry, proposal) in [
        (
            metadata(),
            Some(problem(BRegProblemCode::AuthenticationRefused)),
        ),
        (
            metadata(),
            Some(problem(BRegProblemCode::ProposalSubjectNotCaller)),
        ),
        (metadata(), Some(problem(BRegProblemCode::ResourceNotFound))),
        // Even a mandate refusal on metadata is not an answer about the Proposal.
        (problem(BRegProblemCode::ActingForNotHeld), None),
    ] {
        let run = ProposalRun::first_observation(CallAs::Party).await;
        run.h.make_due(run.id).await;
        let held = run.read("await", 1, registry, proposal).await;
        assert_eq!(held.run.state, "attention");
        assert_eq!(held.run.step, "await");
        assert_eq!(
            held.run.failure_code.as_deref(),
            Some("proposal-unreadable")
        );
        assert!(held.waits[0].next_observation_at.is_none());
        run.issuer.stop().await;
    }
}

#[tokio::test]
async fn a_missing_pair_holds_the_party_wait_before_any_breg_request() {
    let run = ProposalRun::first_observation(CallAs::Party).await;
    run.h.make_due(run.id).await;
    let before = run.inspect().await;
    let record = run.wait_record().await;

    // A readable unpaired snapshot seals the same definition text by itself.
    run.replace_snapshot(&run.h.definition.snapshot().unwrap())
        .await;

    assert!(run.worker.tick().await.expect("eligible wait"));
    assert!(run.server.received_requests().await.unwrap().is_empty());
    let held = run.inspect().await;
    run.assert_wait_held(&before, &held, record, "protected-state-invalid")
        .await;
    let mut expected = before.waits[0].clone();
    expected.next_observation_at = None;
    assert!(json!(held.waits[0]) == json!(expected));
    run.assert_idle(&held).await;
    run.issuer.stop().await;
}

#[tokio::test]
async fn inspect_of_a_held_party_wait_shows_the_code_and_the_last_observation_only() {
    let run = ProposalRun::first_observation(CallAs::Party).await;
    let before = run.inspect().await;
    let held = run.refused_observation().await;
    let wait = &held.waits[0];
    let first = before.waits[0].last_observation.as_ref().unwrap();
    assert!(
        json!(wait.last_observation)
            == json!({
                "state": "submitted", "turn": "official", "submissionVersion": 1,
                "observedAt": first.observed_at, "stateSince": first.state_since
            }),
        "only the last answered observation belongs on the wait"
    );
    assert!(wait.request_link.is_none());
    assert_private_data_absent(&held, run.party.unwrap());

    let Err(error) = run
        .h
        .store
        .check_now_owned(run.id, "await", &operator())
        .await
    else {
        panic!("check-now cannot resume a held wait");
    };
    assert_eq!(error.code, "check-not-waiting");
    run.assert_idle(&held).await;
    run.issuer.stop().await;
}

fn assert_private_data_absent(inspected: &RunInspection, party: Uuid) {
    let inspection = serde_json::to_string(inspected).unwrap();
    let actor = starter();
    let party = party.to_string();
    let refusal = BRegProblemCode::ActingForNotHeld;
    for private in [
        actor.subject.as_str(),
        actor.issuer.as_str(),
        actor.client_id.as_str(),
        party.as_str(),
        PROPOSAL,
        CITY,
        refusal.code(),
        refusal.detail(),
    ] {
        assert!(
            !inspection.contains(private),
            "inspection disclosed private data"
        );
    }
}

#[tokio::test]
async fn a_restored_mandate_resumes_a_held_wait_after_retry_same() {
    let mut run = ProposalRun::first_observation(CallAs::Party).await;
    let identity = run.wait_record().await.identity;
    let held = run.refused_observation().await;

    // Rebuild both the store and HTTP adapters without the starter's context.
    run.restart().await;
    run.assert_idle(&held).await;
    run.retry_same(&held).await;
    let again = run.refused_observation().await;
    run.assert_idle(&again).await;

    run.retry_same(&again).await;
    run.h.make_due(run.id).await;
    let resumed = run.observe(submitted(), 1).await;
    assert_eq!(resumed.run.state, "running");
    assert_eq!(resumed.run.step, "await");
    assert!(resumed.run.failure_code.is_none());
    assert!(run.wait_record().await.identity == identity);
    let wait = &resumed.waits[0];
    assert_eq!(wait.observations, again.waits[0].observations + 1);
    assert!(wait.timeout_at == held.waits[0].timeout_at);
    assert!(wait.next_observation_at.unwrap() > wait.not_before);
    let last = wait.last_observation.as_ref().unwrap();
    let first = held.waits[0].last_observation.as_ref().unwrap();
    assert!(last.observed_at > first.observed_at && last.state_since == first.state_since);

    run.h.make_due(run.id).await;
    let settled = run.observe(applied_response(), 1).await;
    assert_eq!(settled.run.step, "decide");
    assert!(settled.waits.is_empty());
    run.h.drain(&run.worker).await;
    let done = run.inspect().await;
    assert_eq!(done.run.state, "finished");
    assert_eq!(done.run.outcome.as_deref(), Some("applied"));
    assert!(done.run.failure_code.is_none());
    assert!(run.h.kept(run.id).await.is_none());
    assert!(run.server.received_requests().await.unwrap().is_empty());
    run.issuer.stop().await;
}

#[tokio::test]
async fn each_read_keeps_the_latest_observation_and_when_its_state_and_turn_began() {
    let h = harness().await;
    let fake = Fake::new(vec![
        waiting("official"),
        waiting("official"),
        waiting("nobody"),
    ]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1, "read at wait start");
    let first = h.kept(run).await.expect("the wait keeps its row");
    assert_eq!(
        first.observation,
        Some(json!({"state": "submitted", "turn": "official", "submissionVersion": 1}))
    );
    let first_seen = first.observed_at.expect("observed");
    assert_eq!(first.state_since, Some(first_seen));

    h.make_due(run).await;
    h.drain(&worker).await;
    let same = h.kept(run).await.unwrap();
    assert!(same.observed_at.unwrap() > first_seen, "a later read");
    assert_eq!(
        same.state_since,
        Some(first_seen),
        "the same state and turn keep the time they were first seen"
    );

    h.make_due(run).await;
    h.drain(&worker).await;
    let moved = h.kept(run).await.unwrap();
    assert_eq!(moved.observation.unwrap()["turn"], "nobody");
    assert_eq!(
        moved.state_since, moved.observed_at,
        "a new turn starts its own time"
    );
    let view = h.wait_view(run).await;
    assert_eq!(
        view["lastObservation"],
        json!({"state": "submitted", "turn": "nobody", "submissionVersion": 1,
            "observedAt": view["lastObservation"]["observedAt"],
            "stateSince": view["lastObservation"]["stateSince"]})
    );
    assert!(view["lastObservation"]["observedAt"].is_string(), "{view}");
    assert!(
        view.get("requestLink").is_none(),
        "no link without a runtime"
    );
    assert_eq!(
        h.status(run).await,
        ("running".into(), None, None),
        "the run keeps waiting"
    );
}

#[tokio::test]
async fn a_handoff_refusal_on_a_followed_request_keeps_waiting_and_shows_its_code() {
    let h = harness().await;
    let fake = Fake::new(vec![followed(
        seen("submitted", "official", Some("review.initiator-required")),
        CompletionObservation::Pending { retry_after: None },
    )]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(h.status(run).await, ("running".into(), None, None));
    assert_eq!(
        h.wait_view(run).await["lastObservation"]["handoffRefusal"],
        "review.initiator-required"
    );
}

#[tokio::test]
async fn a_held_read_keeps_the_observation_that_explains_it() {
    let h = harness().await;
    let fake = Fake::new(vec![followed(
        seen("submitted", "official", Some("review.refused")),
        CompletionObservation::Hold {
            code: "proposal-handoff-refused".into(),
        },
    )]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(
        h.status(run).await,
        (
            "attention".into(),
            None,
            Some("proposal-handoff-refused".into())
        )
    );
    assert_eq!(
        h.kept(run)
            .await
            .expect("a held wait keeps its row")
            .observation,
        Some(
            json!({"state": "submitted", "turn": "official", "submissionVersion": 1,
            "handoffRefusal": "review.refused"})
        )
    );
}

#[tokio::test]
async fn mandate_not_held_keeps_the_last_proposal_observation_until_retry_same() {
    let h = harness().await;
    // Script the observation result at the wait boundary, without a party call.
    let fake = Fake::new(vec![
        waiting("official"),
        CompletionObservation::Hold {
            code: "mandate-not-held".into(),
        },
        applied(),
    ]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    let before = h.wait_view(run).await;
    assert_eq!(fake.reads(), 1);

    h.make_due(run).await;
    h.drain(&worker).await;
    let held = h
        .store
        .inspect_owned(run, fake.binding_digest(), &operator())
        .await
        .expect("inspect the held wait");
    assert_eq!(held.run.state, "attention");
    assert_eq!(held.run.step, "await");
    assert_eq!(held.run.failure_code.as_deref(), Some("mandate-not-held"));
    assert!(held.run.outcome.is_none());
    assert_eq!(held.waits.len(), 1);
    let wait = &held.waits[0];
    assert_eq!(wait.step, "await");
    assert!(wait.next_observation_at.is_none());
    let last = wait.last_observation.as_ref().expect("last answered read");
    assert_eq!(last.proposal, seen("submitted", "official", None));
    assert_eq!(json!(last), before["lastObservation"]);

    let error = h
        .store
        .check_now_owned(run, "await", &operator())
        .await
        .expect_err("Check now cannot resume a held wait");
    assert_eq!(error.code, "check-not-waiting");
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2, "no automatic read after the hold");
    assert!(h.due_in(run).await.is_none());

    h.store
        .retry_same(run, fake.binding_digest())
        .await
        .unwrap();
    let resumed = h.wait_view(run).await;
    assert_eq!(resumed["observations"], 2);
    assert_eq!(resumed["notBefore"], json!(wait.not_before));
    assert_eq!(resumed["timeoutAt"], before["timeoutAt"]);
    assert_eq!(h.listed(following(PROPOSAL)).await, [run]);
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 3);
    assert_eq!(
        h.status(run).await,
        ("finished".into(), Some("applied".into()), None)
    );
    assert!(h.kept(run).await.is_none());
}

#[tokio::test]
async fn a_read_without_an_answer_keeps_the_last_observation() {
    let h = harness().await;
    let fake = Fake::new(vec![
        waiting("official"),
        CompletionObservation::Retryable {
            code: "remote-unavailable".into(),
            retry_after: None,
        },
    ]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    let before = h.kept(run).await.unwrap();
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2);
    let after = h.kept(run).await.unwrap();
    assert_eq!(after.observation, before.observation);
    assert_eq!(after.observed_at, before.observed_at);
}

#[tokio::test]
async fn the_observation_ends_with_the_wait() {
    let h = harness().await;
    let fake = Fake::new(vec![waiting("official"), applied()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert!(h.kept(run).await.unwrap().observation.is_some());
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(
        h.status(run).await,
        ("finished".into(), Some("applied".into()), None)
    );
    assert!(
        h.kept(run).await.is_none(),
        "the wait and its observation end"
    );
}

impl Harness {
    /// Assert the wait's next read is due at the read floor after its last
    /// answer was saved, not at `resultCheckSeconds`.
    async fn next_read_at_the_floor(&self, run: Uuid) {
        let (floor, next, _) = self.schedule_against_last_read(run).await;
        assert!(
            (30.0..40.0).contains(&floor),
            "the read floor is thirty seconds after the last answer was saved: {floor}"
        );
        assert!(
            next >= floor - 0.001 && next < floor + 10.0,
            "the next read is due at the read floor: {next} against {floor}"
        );
    }
}

/// BReg applies a review-free Proposal just after Submit. A read that shows it
/// `submitted` with nobody's turn schedules the next read at the read floor,
/// so the run settles within about the floor rather than `resultCheckSeconds`.
#[tokio::test]
async fn a_first_read_of_an_automatic_application_reads_again_at_the_read_floor() {
    let h = harness().await;
    let fake = Fake::new(vec![waiting("nobody"), applied()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1, "one read per attempt");
    assert_eq!(h.status(run).await, ("running".into(), None, None));
    h.next_read_at_the_floor(run).await;

    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2);
    assert_eq!(
        h.status(run).await,
        ("finished".into(), Some("applied".into()), None),
        "the run settles at the second read"
    );
}

/// A slow service gets the whole pause after its answer, also when somebody
/// asked for a read while the read ran.
#[tokio::test]
async fn the_pause_between_two_reads_starts_when_the_answer_is_saved() {
    for (change, soon) in [(None, false), (Some("woken_at=clock_timestamp()"), true)] {
        let h = harness().await;
        let read_time = Duration::from_secs(2);
        let fake = Fake::slow(vec![waiting("official")], read_time);
        let worker = Worker::new(h.store.clone(), fake.clone());
        let run = h.admit().await;
        let meanwhile = async {
            while fake.reads() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if let Some(change) = change {
                h.sql(
                    &format!("UPDATE {{schema}}.completion_waits SET {change} WHERE run_id=$1"),
                    run,
                )
                .await;
            }
        };
        tokio::join!(h.drain(&worker), meanwhile);
        assert_eq!(fake.reads(), 1, "{change:?}");
        let (floor, next, _) = h.schedule_against_last_read(run).await;
        assert!((32.0..42.0).contains(&floor), "{change:?}: {floor}");
        assert!(next >= floor - 0.001, "{change:?}: {next} against {floor}");
        assert_eq!(next < floor + 10.0, soon, "{change:?}: {next}");
    }
}

/// The read floor applies to whichever read sees the automatic application;
/// a Proposal someone must act on keeps `resultCheckSeconds`.
#[tokio::test]
async fn any_read_of_an_automatic_application_reads_again_at_the_read_floor() {
    let h = harness().await;
    let fake = Fake::new(vec![waiting("official"), waiting("nobody"), applied()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1);
    let due = h.due_in(run).await.expect("the next read is scheduled");
    assert!(
        due > 60.0,
        "a Proposal an official holds waits for resultCheckSeconds: {due}"
    );

    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2);
    assert_eq!(h.status(run).await.0, "running");
    h.next_read_at_the_floor(run).await;

    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 3);
    assert_eq!(
        h.status(run).await,
        ("finished".into(), Some("applied".into()), None)
    );
}

#[tokio::test]
async fn inspection_offers_the_configured_request_link() {
    let h = harness().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    let path = h
        .project
        .path()
        .canonicalize()
        .unwrap()
        .join("runtime.yaml");
    std::fs::write(
        &path,
        RUNTIME.replace(
            "    profile: follow-up-reader\n",
            "    profile: follow-up-reader\n    requestLink: https://staff.example.test/proposals/{proposalId}\n",
        ),
    )
    .unwrap();
    let runtime = RuntimeConfig::load(&path).unwrap();
    let inspection = h
        .store
        .inspect_runtime_owned(run, &runtime, &operator())
        .await
        .expect("inspect");
    let waits = serde_json::to_value(&inspection.waits).unwrap();
    assert_eq!(
        waits[0]["requestLink"],
        format!("https://staff.example.test/proposals/{PROPOSAL}")
    );
    assert_eq!(waits[0]["lastObservation"]["turn"], "official");
}

/// Early reads spend the read budget. A wait whose budget is spent still
/// reaches its timeout route when the timeout comes, rather than holding.
#[tokio::test]
async fn a_wait_read_early_many_times_still_reaches_its_timeout_route() {
    let h = harness().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    // Ninety seconds at the thirty-second floor allow four reads.
    h.sql(
        "UPDATE {schema}.completion_waits SET started_at=timeout_at-interval '90 seconds' WHERE run_id=$1",
        run,
    )
    .await;
    for _ in 0..3 {
        h.make_due(run).await;
        h.drain(&worker).await;
    }
    assert_eq!(fake.reads(), 4);
    assert_eq!(h.wait_view(run).await["observations"], 4);
    h.sql(
        "UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second',started_at=clock_timestamp()-interval '91 seconds' WHERE run_id=$1",
        run,
    )
    .await;
    h.make_due(run).await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 4, "no read past the budget");
    assert_eq!(
        h.status(run).await,
        ("finished".into(), Some("late".into()), None)
    );
    assert!(h.kept(run).await.is_none());
}

/// Check now on a wait that follows a Proposal brings the next read forward
/// through the same read floor and budget as any other read, and the read it
/// brings forward still keeps what the Proposal showed.
#[tokio::test]
async fn check_now_on_a_followed_proposal_keeps_the_read_floor_and_counts_against_the_budget() {
    let h = harness().await;
    let fake = Fake::new(vec![waiting("official"), waiting("party")]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1, "read at wait start");
    let scheduled = h.due_in(run).await.expect("the wait is scheduled");
    assert!(
        scheduled > 60.0,
        "the next scheduled read is not close: {scheduled}"
    );

    let answer = h
        .store
        .check_now_owned(run, "await", &operator())
        .await
        .expect("a followed wait takes Check now");
    assert_eq!(answer.step, "await");
    assert_eq!(answer.observations, 1);
    assert!(answer.observation_limit > answer.observations);
    let (floor, next, no_later_than_floor_or_now) = h.schedule_against_last_read(run).await;
    assert!(
        (30.0..40.0).contains(&floor),
        "the read floor is thirty seconds after the last answer was saved: {floor}"
    );
    assert!(
        next >= floor - 0.001,
        "Check now never schedules a read inside the floor: {next} against {floor}"
    );
    assert!(
        no_later_than_floor_or_now,
        "Check now brings the read forward to the floor, or to now once the floor has passed: {next}"
    );
    assert!(answer.next_observation_at.is_some());
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 1, "Check now never reads inside the floor");

    // The floor passes: the early read happens, counts, and keeps its view.
    h.sql(
        "UPDATE {schema}.completion_waits SET not_before=clock_timestamp()-interval '1 second' WHERE run_id=$1",
        run,
    )
    .await;
    h.sql(
        "UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND step='await'",
        run,
    )
    .await;
    h.drain(&worker).await;
    assert_eq!(fake.reads(), 2, "the early read reached the product");
    assert_eq!(h.status(run).await.0, "running");
    assert_eq!(h.wait_view(run).await["observations"], 2);
    assert_eq!(
        h.kept(run).await.unwrap().observation.unwrap()["turn"],
        "party"
    );
    let due = h.due_in(run).await.expect("the wait is still scheduled");
    assert!(
        due > 60.0,
        "the next scheduled read waits the configured interval again: {due}"
    );
    let again = h
        .store
        .check_now_owned(run, "await", &operator())
        .await
        .unwrap();
    assert_eq!(again.observations, 2);
    assert_eq!(again.observation_limit, answer.observation_limit);
}

const OTHER_PROPOSAL: &str = "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9";

impl Harness {
    async fn listed(&self, filter: RunListFilter) -> Vec<Uuid> {
        self.page(100, None, filter)
            .await
            .expect("list")
            .runs
            .iter()
            .map(|run| run.run_id)
            .collect()
    }

    async fn page(
        &self,
        limit: u32,
        cursor: Option<&str>,
        filter: RunListFilter,
    ) -> registry_coordinator::Result<registry_coordinator::store::RunListPage> {
        self.store
            .list_owned_page(
                limit,
                cursor,
                filter,
                &operator(),
                &["proposal-wait".to_owned()],
            )
            .await
    }
}

fn following(proposal: &str) -> RunListFilter {
    RunListFilter {
        proposal: Some(Uuid::parse_str(proposal).unwrap()),
        ..RunListFilter::default()
    }
}

fn on_turn(turn: ProposalTurn) -> RunListFilter {
    RunListFilter {
        turn: Some(turn),
        ..RunListFilter::default()
    }
}

#[tokio::test]
async fn runs_are_listed_by_the_proposal_they_follow_and_its_last_turn() {
    let h = harness().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let first = h.admit().await;
    h.drain(&worker).await;
    fake.reads.lock().unwrap().push_back(waiting("party"));
    let other = h.admit_following(OTHER_PROPOSAL).await;
    h.drain(&worker).await;
    fake.reads.lock().unwrap().push_back(waiting("official"));
    let second = h.admit().await;
    h.drain(&worker).await;

    assert_eq!(h.listed(following(PROPOSAL)).await, [second, first]);
    assert_eq!(h.listed(following(OTHER_PROPOSAL)).await, [other]);
    assert!(h
        .listed(following("6b7c8d9e-0f1a-4b2c-8d3e-4f5a6b7c8d9e"))
        .await
        .is_empty());
    assert_eq!(
        h.listed(on_turn(ProposalTurn::Official)).await,
        [second, first]
    );
    assert_eq!(h.listed(on_turn(ProposalTurn::Party)).await, [other]);
    assert!(h.listed(on_turn(ProposalTurn::Nobody)).await.is_empty());

    // A run whose wait ended is no longer waiting on the Proposal.
    fake.reads.lock().unwrap().push_back(applied());
    h.make_due(first).await;
    h.drain(&worker).await;
    assert_eq!(h.listed(following(PROPOSAL)).await, [second]);
}

#[tokio::test]
async fn a_list_cursor_carries_the_proposal_and_turn_filters() {
    let h = harness().await;
    let fake = Fake::new(vec![]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let first = h.admit().await;
    let second = h.admit().await;
    h.drain(&worker).await;

    let filter = RunListFilter {
        proposal: Some(Uuid::parse_str(PROPOSAL).unwrap()),
        turn: Some(ProposalTurn::Official),
        ..RunListFilter::default()
    };
    let page = h.page(1, None, filter.clone()).await.unwrap();
    assert_eq!(page.runs[0].run_id, second);
    let cursor = page.next_cursor.expect("another page");
    assert!(
        !cursor.contains(PROPOSAL) && !cursor.contains(&PROPOSAL.replace('-', "")),
        "the cursor names no Proposal in clear"
    );
    let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(&cursor).unwrap()).unwrap();
    assert!(!decoded.contains(PROPOSAL), "{decoded}");
    let next = h.page(1, Some(&cursor), filter.clone()).await.unwrap();
    assert_eq!(next.runs[0].run_id, first);

    for changed in [
        following(PROPOSAL),
        on_turn(ProposalTurn::Official),
        RunListFilter {
            proposal: Some(Uuid::parse_str(OTHER_PROPOSAL).unwrap()),
            ..filter.clone()
        },
        RunListFilter {
            turn: Some(ProposalTurn::Party),
            ..filter.clone()
        },
    ] {
        assert_eq!(
            h.page(1, Some(&cursor), changed).await.unwrap_err().code,
            "request.invalid"
        );
    }

    // A cursor from an earlier version is refused.
    for version in [1, 2] {
        let mut earlier: Value = serde_json::from_str(&decoded).unwrap();
        earlier["version"] = json!(version);
        let earlier = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&earlier).unwrap());
        assert_eq!(
            h.page(1, Some(&earlier), filter.clone())
                .await
                .unwrap_err()
                .code,
            "request.invalid"
        );
    }
}

fn finished_with(outcome: &str) -> RunListFilter {
    RunListFilter {
        outcome: Some(outcome.into()),
        ..RunListFilter::default()
    }
}

#[tokio::test]
async fn runs_are_listed_by_the_outcome_they_finished_with_and_the_cursor_carries_it() {
    let h = harness().await;
    let fake = Fake::new(vec![applied(), applied()]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    let first = h.admit().await;
    h.drain(&worker).await;
    let second = h.admit().await;
    h.drain(&worker).await;
    let waiting_run = h.admit().await;
    h.drain(&worker).await;
    assert_eq!(h.status(waiting_run).await.0, "running");

    assert_eq!(h.listed(finished_with("applied")).await, [second, first]);
    assert!(h.listed(finished_with("rejected")).await.is_empty());
    assert!(
        h.listed(finished_with("not-an-outcome-here"))
            .await
            .is_empty(),
        "a well-formed name no run finished with selects nothing"
    );
    assert_eq!(
        h.listed(RunListFilter {
            state: Some(registry_coordinator::store::RunListState::Running),
            ..finished_with("applied")
        })
        .await,
        Vec::<Uuid>::new(),
        "the outcome composes with the other filters"
    );

    let page = h.page(1, None, finished_with("applied")).await.unwrap();
    assert_eq!(page.runs[0].run_id, second);
    let cursor = page.next_cursor.expect("another page");
    let next = h
        .page(1, Some(&cursor), finished_with("applied"))
        .await
        .unwrap();
    assert_eq!(next.runs[0].run_id, first);
    for changed in [RunListFilter::default(), finished_with("rejected")] {
        assert_eq!(
            h.page(1, Some(&cursor), changed).await.unwrap_err().code,
            "request.invalid"
        );
    }
    let unfiltered = h
        .page(1, None, RunListFilter::default())
        .await
        .unwrap()
        .next_cursor
        .expect("another page");
    assert_eq!(
        h.page(1, Some(&unfiltered), finished_with("applied"))
            .await
            .unwrap_err()
            .code,
        "request.invalid",
        "a cursor from an unfiltered list does not continue a filtered one"
    );
}

#[tokio::test]
async fn doctor_counts_proposal_waits_by_their_last_turn_without_reading_breg() {
    let h = harness().await;
    let fake = Fake::new(vec![
        waiting("official"),
        waiting("party"),
        waiting("party"),
        CompletionObservation::Retryable {
            code: "remote-unavailable".into(),
            retry_after: None,
        },
    ]);
    let worker = Worker::new(h.store.clone(), fake.clone());
    for _ in 0..4 {
        h.admit().await;
        h.drain(&worker).await;
    }
    let reads = fake.reads();
    let doctor = serde_json::to_value(h.store.doctor().await.unwrap()).unwrap();
    assert_eq!(fake.reads(), reads, "doctor reads no Proposal");
    assert_eq!(
        doctor["proposalWaitsByTurn"],
        json!({"party": 2, "official": 1, "nobody": 0, "unobserved": 1})
    );
}

fn party_get(package_blocked: bool) -> ResponseTemplate {
    let mut document = submitted_proposal();
    document["revision"] = json!(3);
    document["turn"] = json!("party");
    document["status"] = json!("awaiting-party");
    let mut progress = json!({
        "mode": "automatic",
        "state": "awaiting-review",
        "automaticRetry": {"scheduled": false, "attempts": 0, "maximumAttempts": 3}
    });
    if package_blocked {
        document["blockedReason"] = json!("package-changed");
        progress["state"] = json!("blocked");
        progress["reason"] = json!("package-changed");
        progress["recovery"] = json!("rebase");
    }
    document["applicationStatus"] = progress;
    response(200, document)
}

fn app_blocked_get(
    version: u32,
    reason: &str,
    recovery: &str,
    automatic: bool,
) -> ResponseTemplate {
    let mut document = submitted_proposal();
    document["submissionVersion"] = json!(version);
    document["revision"] = json!(3);
    document["turn"] = json!("party");
    document["status"] = json!("awaiting-party");
    let mut status = json!({
        "mode": if automatic { "automatic" } else { "manual" },
        "state": "blocked",
        "reason": reason,
        "recovery": recovery
    });
    if automatic {
        status["automaticRetry"] = json!({
            "scheduled": false,
            "attempts": if reason == "attempts-exhausted" { 3 } else { 1 },
            "maximumAttempts": 3
        });
    }
    document["applicationStatus"] = status;
    response(200, document)
}

fn scheduled_retry_get() -> ResponseTemplate {
    let mut document = submitted_proposal();
    document["revision"] = json!(3);
    document["turn"] = json!("nobody");
    document["status"] = json!("approved");
    document["decision"] =
        json!({"status": "approved", "decidedAt": "2026-09-19T00:01:00.000001Z"});
    document["applicationStatus"] = json!({
        "mode": "automatic",
        "state": "pending",
        "reason": "dependency-outage",
        "recovery": "retry",
        "automaticRetry": {"scheduled": true, "attempts": 1, "maximumAttempts": 3}
    });
    response(200, document)
}

fn terminal_or_rebased(version: u32, state: &str) -> ResponseTemplate {
    let mut document = submitted_proposal();
    document["submissionVersion"] = json!(version);
    document["state"] = json!(state);
    document["revision"] = json!(if state == "applied" { 7 } else { 6 });
    document["turn"] = json!(if state == "submitted" {
        "official"
    } else {
        "nobody"
    });
    if state == "applied" {
        document["application"] = json!({
            "applicationId": Uuid::new_v4(),
            "submissionVersion": version,
            "effectDigest": document["effectDigest"],
            "resultLinks": []
        });
    }
    response(200, document)
}

fn receipt_for_version(proposal: &str, version: u32, state: &str) -> Value {
    json!({
        "proposalId": proposal,
        "actionId": ACTION,
        "actionRevision": REVISION,
        "submissionVersion": version,
        "state": state
    })
}

async fn accepted_service_follow(operation: Operation) -> ProposalRun {
    let run = match operation {
        Operation::ReadProposal => {
            let run = ProposalRun::admit(project(), json!({"proposalId": PROPOSAL}), None).await;
            run.read("call", 1, metadata(), Some(submitted())).await;
            run
        }
        Operation::StartProposal => {
            let mut workflow = project();
            workflow["operations"]["follow"]["uses"] = json!(operation.as_str());
            let input = json!({"input": {
                "facilityId": Uuid::new_v4(),
                "addressLine": "Synthetic street",
                "city": CITY,
                "postalCode": "12345"
            }});
            ProposalRun::admit(workflow, input, None).await
        }
        Operation::SubmitProposal => submit_run(project(), None).await,
        _ => unreachable!("only Proposal follows"),
    };
    if operation != Operation::ReadProposal {
        let submit = operation == Operation::SubmitProposal;
        run.refuse_write(submit, if submit { submitted() } else { draft() })
            .await;
        assert!(run.worker.tick().await.expect("call tick"));
        let keys = run.assert_submit_writes(submit).await;
        assert_eq!(keys.len(), if submit { 2 } else { 1 });
        if submit {
            assert_ne!(keys[0], keys[1], "Start and Submit use distinct keys");
        }
        run.server.reset().await;
    }
    let accepted = run.inspect().await;
    assert!(accepted.run.run_id == run.id && accepted.run.step == "await");
    assert_eq!(accepted.waits[0].observations, 0);
    let state = if operation == Operation::StartProposal {
        "draft"
    } else {
        "submitted"
    };
    run.assert_step_outputs(json!({"call": receipt_for_version(PROPOSAL, 1, state)}))
        .await;
    run
}

async fn assert_returned_finish(run: ProposalRun, version: u32, expected_decision: Option<Value>) {
    let id = run.id;
    let mut returned = json!({
        "outcome": "returned",
        "proposalId": PROPOSAL,
        "submissionVersion": version,
        "actionRevision": REVISION,
        "input": {"city": CITY}
    });
    if let Some(decision) = expected_decision {
        returned["decision"] = decision;
    }
    run.assert_step_outputs(json!({"call": receipt_for(PROPOSAL), "await": returned}))
        .await;
    assert!(run.h.kept(id).await.is_none());
    run.h.drain(&run.worker).await;
    assert!(run.server.received_requests().await.unwrap().is_empty());
    let done = run.inspect_after_restart().await;
    assert!(done.run.run_id == id && done.run.state == "finished");
    assert_eq!(done.run.outcome.as_deref(), Some("returned"));
    assert!(done.run.failure_code.is_none() && done.waits.is_empty());
}

enum BlockedRecovery {
    CancelInBreg,
    RebaseAndResubmit,
    CancelRun,
}

async fn assert_blocked_wait_lifecycle(
    mut run: ProposalRun,
    operation: Operation,
    blocked: ResponseTemplate,
    expected_code: &str,
    recovery: BlockedRecovery,
) {
    let id = run.id;
    run.restart().await;
    let before = run.inspect().await;
    let record = run.wait_record().await;
    let expected_observations = before.waits[0].observations + 1;

    run.h.make_due(id).await;
    let held = run.observe(blocked.clone(), 1).await;
    run.assert_wait_held(&before, &held, record, expected_code)
        .await;
    assert!(held.recovery.retry_allowed && held.recovery.reason.is_none());
    let wait = &held.waits[0];
    assert_eq!(wait.observations, expected_observations);
    assert!(wait.next_observation_at.is_none());
    assert_eq!(wait.timeout_at, before.waits[0].timeout_at);
    let last = wait.last_observation.as_ref().expect("blocked observation");
    assert_eq!(last.proposal, seen("submitted", "party", None));
    let kept = run.h.kept(id).await.expect("persisted held wait");
    assert_eq!(
        kept.observation,
        Some(json!({"state": "submitted", "turn": "party", "submissionVersion": 1}))
    );
    assert_eq!(kept.observed_at, Some(last.observed_at));
    assert_eq!(kept.state_since, Some(last.state_since));

    let error = run
        .h
        .store
        .check_now_owned(id, "await", &operator())
        .await
        .expect_err("Check now cannot resume a held wait");
    assert_eq!(error.code, "check-not-waiting");
    run.assert_idle(&held).await;

    run.restart().await;
    run.assert_idle(&held).await;

    // Retrying before the BReg block is cleared holds again cleanly. Sample
    // wait_record and generation after retry_same drains its floor pause.
    run.retry_same(&held).await;
    let before_again = run.inspect().await;
    let record_again = run.wait_record().await;
    let gen_again = job_at(&before_again, "await").generation;
    run.h.make_due(id).await;
    let again = run.observe(blocked, 1).await;
    run.assert_wait_held(&before_again, &again, record_again, expected_code)
        .await;
    assert_eq!(again.waits[0].observations, expected_observations + 1);
    assert_eq!(job_at(&again, "await").generation, gen_again);
    run.assert_idle(&again).await;

    match recovery {
        BlockedRecovery::CancelInBreg => {
            run.retry_same(&again).await;
            run.h.make_due(id).await;
            let settled = run.observe(terminal_or_rebased(1, "cancelled"), 1).await;
            assert!(settled.run.step == "decide" && settled.waits.is_empty());
            run.h.drain(&run.worker).await;
            let done = run.inspect_after_restart().await;
            assert_eq!(done.run.outcome.as_deref(), Some("cancelled"));
            assert!(done.waits.is_empty());
        }
        BlockedRecovery::RebaseAndResubmit => {
            run.retry_same(&again).await;
            run.h.make_due(id).await;
            let resumed = run.observe(terminal_or_rebased(2, "submitted"), 1).await;
            if operation == Operation::SubmitProposal {
                assert!(resumed.run.step == "decide" && resumed.waits.is_empty());
                assert_returned_finish(run, 2, None).await;
            } else {
                assert_eq!(resumed.run.state, "running");
                assert_eq!(
                    resumed.waits[0]
                        .last_observation
                        .as_ref()
                        .unwrap()
                        .proposal
                        .submission_version,
                    2
                );
                run.h.make_due(id).await;
                let settled = run.observe(terminal_or_rebased(2, "applied"), 1).await;
                assert!(settled.run.step == "decide" && settled.waits.is_empty());
                run.h.drain(&run.worker).await;
                let done = run.inspect_after_restart().await;
                assert_eq!(done.run.outcome.as_deref(), Some("applied"));
                assert!(done.waits.is_empty());
            }
        }
        BlockedRecovery::CancelRun => {
            // Both calls succeeded before the wait. Cancelling stops the wait
            // and leaves the delivered effect visible after restart.
            assert_eq!(run.cancel().await, "cancelled");
            assert!(!run.worker.tick().await.unwrap());
            assert!(run.h.kept(id).await.is_none());
            assert!(run.server.received_requests().await.unwrap().is_empty());
            let done = run.inspect_after_restart().await;
            assert_eq!(done.run.state, "cancelled");
            assert_draft_effect(&done, true);
            assert!(done.run.cancel_requested && !done.recovery.retry_allowed);
            assert_eq!(done.recovery.reason, Some(RetryBlockReason::Cancelled));
            assert!(done.waits.is_empty());
        }
    }
}

#[tokio::test]
async fn blocked_proposal_waits_persist_holds_and_recover_or_cancel() {
    // Exercise each distinct recovery and cancellation path across operations
    // and both block signals, starting SubmitProposal from a pending retry so
    // non-blocked scheduled retries are proven to keep waiting first.
    for (operation, first_reply, first_turn, blocked, code, recovery) in [
        (
            Operation::SubmitProposal,
            scheduled_retry_get(),
            "nobody",
            party_get(true),
            "proposal-package-changed",
            BlockedRecovery::RebaseAndResubmit,
        ),
        (
            Operation::StartProposal,
            submitted(),
            "official",
            party_get(true),
            "proposal-package-changed",
            BlockedRecovery::RebaseAndResubmit,
        ),
        (
            Operation::ReadProposal,
            submitted(),
            "official",
            app_blocked_get(1, "application-refused", "revise", false),
            "proposal-application-blocked",
            BlockedRecovery::CancelInBreg,
        ),
        (
            Operation::StartProposal,
            submitted(),
            "official",
            app_blocked_get(1, "attempts-exhausted", "correct-input", true),
            "proposal-application-blocked",
            BlockedRecovery::CancelRun,
        ),
        (
            Operation::SubmitProposal,
            submitted(),
            "official",
            app_blocked_get(1, "application-refused", "revise", false),
            "proposal-application-blocked",
            BlockedRecovery::CancelRun,
        ),
    ] {
        let run = accepted_service_follow(operation).await;
        let first = run.observe(first_reply, 1).await;
        assert_eq!(first.run.state, "running");
        assert_eq!(first.waits[0].observations, 1);
        assert_eq!(
            first.waits[0].last_observation.as_ref().unwrap().proposal,
            seen("submitted", first_turn, None)
        );
        assert_blocked_wait_lifecycle(run, operation, blocked, code, recovery).await;
    }

    // Real human changes-requested return still settles SubmitProposal with its decision.
    let changes_decision = json!({
        "status": "changes-requested",
        "decidedAt": "2026-09-19T00:01:00.000001Z",
        "publicReason": "Synthetic public reason."
    });
    let mut changes_requested = submitted_proposal();
    changes_requested["revision"] = json!(3);
    changes_requested["turn"] = json!("party");
    changes_requested["status"] = json!("awaiting-party");
    changes_requested["decision"] = changes_decision.clone();
    let run = accepted_service_follow(Operation::SubmitProposal).await;
    let _ = run.observe(submitted(), 1).await;
    run.h.make_due(run.id).await;
    let settled = run.observe(response(200, changes_requested), 1).await;
    assert!(settled.run.step == "decide" && settled.waits.is_empty());
    assert_returned_finish(run, 1, Some(changes_decision)).await;
}

fn read_only_project() -> Value {
    let mut workflow = project();
    let flow = &mut workflow["workflow"];
    flow["steps"] = json!({
        "call": {
            "type": "call",
            "operation": "follow",
            "input": {"type": "input"},
            "next": "done"
        },
        "done": {"type": "finish", "outcome": "read"}
    });
    flow["outcomes"] = json!({"read": {"type": "null"}});
    workflow
}

async fn assert_initial_read_held(run: &ProposalRun, held: &RunInspection, code: &str) {
    assert_eq!(held.run.state, "attention");
    assert_eq!(held.run.step, "call");
    assert_eq!(held.run.failure_code.as_deref(), Some(code));
    assert!(!held.run.uncertain && held.run.next_due_at.is_none());
    assert_eq!(job_at(held, "call").state, "dead-lettered");
    assert!(held.waits.is_empty() && held.effects.is_empty());
    assert!(held.recovery.retry_allowed && held.recovery.reason.is_none());
    run.assert_step_outputs(json!({})).await;
    run.assert_idle(held).await;
}

async fn assert_text_absent(run: &ProposalRun, forbidden: &str) {
    let leaked: bool = run
        .h
        .client()
        .await
        .query_one(
            &format!(
                "SELECT EXISTS(
                     SELECT 1 FROM {0}.runs r
                     JOIN {0}.jobs j USING (run_id)
                     LEFT JOIN {0}.completion_waits w USING (run_id)
                     WHERE r.run_id=$1 AND strpos(jsonb_build_array(r,j,w)::text,$2)>0
                 )",
                run.h.namespace
            ),
            &[&run.id, &forbidden],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!leaked, "raw remote text must not be persisted");
}

#[tokio::test]
async fn initial_read_of_blocked_proposal_holds_immediately_with_or_without_wait() {
    for (with_wait, blocked, expected_code) in [
        (true, party_get(true), "proposal-package-changed"),
        (
            false,
            app_blocked_get(1, "application-refused", "revise", false),
            "proposal-application-blocked",
        ),
    ] {
        let workflow = if with_wait {
            project()
        } else {
            read_only_project()
        };
        let mut run = ProposalRun::admit(workflow, json!({"proposalId": PROPOSAL}), None).await;
        let id = run.id;
        let held = run.read("call", 1, metadata(), Some(blocked.clone())).await;
        assert_initial_read_held(&run, &held, expected_code).await;

        run.restart().await;
        run.assert_idle(&held).await;

        run.retry_same_owned(&held).await;
        let again = run.read("call", 1, metadata(), Some(blocked)).await;
        assert_initial_read_held(&run, &again, expected_code).await;
        assert_eq!(job_at(&again, "call").generation, 2);

        run.retry_same_owned(&again).await;
        if with_wait {
            let accepted = run
                .read(
                    "call",
                    1,
                    metadata(),
                    Some(terminal_or_rebased(2, "submitted")),
                )
                .await;
            assert_eq!(accepted.run.step, "await");
            run.assert_step_outputs(json!({"call": receipt_for_version(PROPOSAL, 2, "submitted")}))
                .await;
            let settled = run.observe(terminal_or_rebased(2, "applied"), 1).await;
            assert!(settled.run.step == "decide" && settled.waits.is_empty());
        } else {
            let advanced = run
                .read(
                    "call",
                    1,
                    metadata(),
                    Some(terminal_or_rebased(1, "cancelled")),
                )
                .await;
            assert_eq!(advanced.run.step, "done");
            run.assert_step_outputs(json!({"call": receipt_for_version(PROPOSAL, 1, "cancelled")}))
                .await;
        }
        run.h.drain(&run.worker).await;
        let done = run.inspect_after_restart().await;
        assert!(done.run.run_id == id && done.run.state == "finished");
        assert_eq!(
            done.run.outcome.as_deref(),
            Some(if with_wait { "applied" } else { "read" })
        );
    }

    // Party initial read holds immediately and cancels cleanly; active retry succeeds.
    let party = Uuid::new_v4();
    let party_run = ProposalRun::admit(
        party_project(),
        json!({"partyId": party, "proposalId": PROPOSAL}),
        Some(party),
    )
    .await;
    let held = party_run
        .read("call", 1, metadata(), Some(party_get(true)))
        .await;
    assert_initial_read_held(&party_run, &held, "proposal-package-changed").await;
    assert_eq!(party_run.cancel().await, "cancelled");
    let cancelled = party_run.inspect_after_restart().await;
    assert_eq!(cancelled.run.state, "cancelled");
    assert_eq!(cancelled.recovery.reason, Some(RetryBlockReason::Cancelled));

    let retry_read =
        ProposalRun::admit(read_only_project(), json!({"proposalId": PROPOSAL}), None).await;
    let advanced = retry_read
        .read("call", 1, metadata(), Some(scheduled_retry_get()))
        .await;
    assert_eq!(advanced.run.step, "done");
    retry_read.h.drain(&retry_read.worker).await;
    assert_eq!(
        retry_read
            .inspect_after_restart()
            .await
            .run
            .outcome
            .as_deref(),
        Some("read")
    );
}

/// A Proposal whose only block signal is its reason.
fn reason_blocked_get(turn: &str, reason: &str) -> ResponseTemplate {
    let mut document = submitted_proposal();
    document["revision"] = json!(3);
    document["turn"] = json!(turn);
    document["status"] = json!(if turn == "party" {
        "awaiting-party"
    } else {
        "in-review"
    });
    document["blockedReason"] = json!(reason);
    response(200, document)
}

/// A reason this release does not know still holds the run, for a run that
/// submitted the Proposal and for one that only follows it. Its text is not
/// kept, and the run goes on once BReg reports the block cleared.
#[tokio::test]
async fn every_blocked_reason_holds_a_run_until_the_block_clears() {
    for operation in [Operation::SubmitProposal, Operation::ReadProposal] {
        for reason in ["review-ended", "a-later-reason"] {
            for turn in ["party", "official"] {
                let run = accepted_service_follow(operation).await;
                let _ = run.observe(submitted(), 1).await;
                let before = run.inspect().await;
                let record = run.wait_record().await;
                run.h.make_due(run.id).await;
                let held = run.observe(reason_blocked_get(turn, reason), 1).await;
                run.assert_wait_held(&before, &held, record, "proposal-application-blocked")
                    .await;
                assert_eq!(
                    held.waits[0].last_observation.as_ref().unwrap().proposal,
                    seen("submitted", turn, None),
                    "{operation:?}: {reason} on turn {turn}"
                );
                assert_text_absent(&run, reason).await;

                run.retry_same(&held).await;
                run.h.make_due(run.id).await;
                let resumed = run.observe(submitted(), 1).await;
                assert_eq!(resumed.run.state, "running");
                run.h.make_due(run.id).await;
                let settled = run.observe(terminal_or_rebased(1, "applied"), 1).await;
                assert!(settled.run.step == "decide" && settled.waits.is_empty());
                run.h.drain(&run.worker).await;
                let done = run.inspect().await;
                assert_eq!(
                    done.run.outcome.as_deref(),
                    Some("applied"),
                    "{operation:?}: {reason} on turn {turn}"
                );
                run.issuer.stop().await;
            }
        }
    }
}

#[tokio::test]
async fn malformed_blocked_reason_holds_wait_and_fails_read_without_persisting_text() {
    let mut unknown = submitted_proposal();
    unknown["revision"] = json!(3);
    unknown["turn"] = json!("party");
    unknown["status"] = json!("awaiting-party");
    unknown["blockedReason"] = json!("Unknown block");

    let run = accepted_service_follow(Operation::SubmitProposal).await;
    let _ = run.observe(submitted(), 1).await;
    let before = run.inspect().await;
    let record = run.wait_record().await;
    run.h.make_due(run.id).await;
    let held = run.observe(response(200, unknown.clone()), 1).await;
    run.assert_wait_held(&before, &held, record, "invalid-response")
        .await;
    assert_eq!(
        held.waits[0].last_observation.as_ref().unwrap().proposal,
        seen("submitted", "official", None)
    );
    assert_text_absent(&run, "Unknown block").await;
    run.issuer.stop().await;

    let initial =
        ProposalRun::admit(read_only_project(), json!({"proposalId": PROPOSAL}), None).await;
    let failed = initial
        .read("call", 1, metadata(), Some(response(200, unknown)))
        .await;
    assert_eq!(failed.run.state, "failed");
    assert_eq!(failed.run.failure_code.as_deref(), Some("invalid-response"));
    assert_text_absent(&initial, "Unknown block").await;
    initial.issuer.stop().await;
}

struct RefusingAdapter {
    fail_prepare: bool,
    code: &'static str,
}

#[async_trait]
impl AdapterSet for RefusingAdapter {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn prepare(&self, request: &CallRequest) -> Result<Option<Vec<u8>>, CallOutcome> {
        assert_eq!(request.operation, Operation::StartProposal);
        if self.fail_prepare {
            Err(CallOutcome::Refused {
                code: self.code.into(),
            })
        } else {
            Ok(Some(vec![1]))
        }
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        assert_eq!(request.operation, Operation::StartProposal);
        assert!(!self.fail_prepare, "failed preparation must not dispatch");
        CallOutcome::Refused {
            code: self.code.into(),
        }
    }
}

#[tokio::test]
async fn unrelated_refusals_carrying_blocked_proposal_codes_fail_instead_of_holding() {
    let mut workflow = project();
    workflow["operations"]["follow"]["uses"] = json!("breg.start-proposal/v1");
    let h = harness_for(workflow).await;
    for code in ["proposal-package-changed", "proposal-application-blocked"] {
        for fail_prepare in [true, false] {
            let worker = Worker::new(
                h.store.clone(),
                Arc::new(RefusingAdapter { fail_prepare, code }),
            );
            let input = json!({"input": {
                "facilityId": Uuid::new_v4(),
                "addressLine": "Synthetic street",
                "city": CITY,
                "postalCode": "12345"
            }});
            let run = h
                .store
                .admit(
                    &h.definition,
                    input,
                    "synthetic-producer",
                    &Uuid::new_v4().to_string(),
                    "binding-a",
                )
                .await
                .expect("admit");
            h.drain(&worker).await;
            let inspected = h.store.inspect(run, "binding-a").await.expect("inspect");
            assert_eq!(inspected.run.state, "failed");
            assert_eq!(inspected.run.failure_code.as_deref(), Some(code));
            assert!(!inspected.run.uncertain && inspected.waits.is_empty());
            assert!(inspected.effects.is_empty());
        }
    }
}
