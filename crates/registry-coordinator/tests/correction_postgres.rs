// SPDX-License-Identifier: Apache-2.0
//! Real PostgreSQL checkpoints and maintained HTTP clients. Only the remote
//! products are replaced, with replies from the example's offline fixture.
#![cfg(feature = "postgres-test")]
#[path = "support/story.rs"]
mod story;
mod support;

use axum::http::{Request as HttpRequest, StatusCode};
use chrono::Utc;
use registry_casework_client::{submission_digest, ReviewCreateRequest};
use registry_coordinator::{
    adapters::{ConnectionConfig, HttpAdapters},
    definition::Definition,
    deployment,
    http::{self, HttpState},
    protocol::AdapterSet,
    reason::{CoordinatorReason, CoordinatorReasonCode},
    runtime::{CaseworkConnectionConfig, RuntimeConfig},
    store::{Actor, RanOut, RunListFilter, Store},
    worker::Worker,
};
use registry_platform_crypto::delivery_signature::{sign, DeliveryKey, DeliveryKeys};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, Request, ResponseTemplate,
};

fn response(status: u16, value: Value) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("traceparent", support::TRACE)
        .set_body_json(value)
}

/// The register's own names for its status and submission time.
type Fields = [&'static str; 2];
const EXAMPLE: Fields = ["status", "submittedAt"];
const RENAMED: Fields = ["lifecycle", "lodgedOn"];
/// The renamed register's own code for a submitted revision.
const LODGED: &str = "LODGED";

struct Journey {
    _root: tempfile::TempDir,
    _issuer: registry_platform_testing::TestAuthorizationServer,
    _token: MockServer,
    products: MockServer,
    config: RuntimeConfig,
    fixture: Value,
    fields: Fields,
    adapters: Arc<HttpAdapters>,
    store: Arc<Store>,
    url: String,
    namespace: String,
    run: Uuid,
    binding: String,
}

impl Journey {
    async fn start() -> Self {
        Self::configured(false, true, support::RECORD).await
    }

    async fn configured(service_deadline: bool, cutoff: bool, record: &str) -> Self {
        Self::installed(service_deadline, cutoff, record, EXAMPLE, None).await
    }

    /// `years` replaces the thirty days for the whole case.
    async fn installed(
        service_deadline: bool,
        cutoff: bool,
        record: &str,
        fields: Fields,
        years: Option<u32>,
    ) -> Self {
        let mut project = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples/revise-application");
        let mut fixture = registry_platform_yaml::Reader::new("correct-twice.yaml")
            .scan(&std::fs::read(project.join("fixtures/correct-twice.yaml")).unwrap())
            .unwrap()
            .unwrap()
            .to_json_value();
        fixture["input"]["applicationId"] = json!(record);
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        if fields != EXAMPLE {
            project = rename_fields(&project, root.path(), &mut fixture, fields);
        }
        let source = Definition::load(&project).unwrap();
        let mut snapshot: Value = serde_json::from_str(&source.snapshot().unwrap()).unwrap();
        let workflow = &mut snapshot["workflow"];
        if !cutoff {
            // Retained definitions without a decision cutoff used a direct return.
            workflow
                .as_object_mut()
                .unwrap()
                .remove("correctionWindows");
            workflow
                .as_object_mut()
                .unwrap()
                .remove("completionCutoffs");
            for field in ["outcomes", "steps", "followUp"] {
                workflow[field]
                    .as_object_mut()
                    .unwrap()
                    .remove("correction-overdue");
            }
        }
        if let Some(years) = years {
            workflow.as_object_mut().unwrap().remove("deadline");
            workflow["limit"] = json!({"after":{"years":years},"anchor":{"type":"case-started"}});
            workflow["timezone"] = json!("Africa/Dakar");
        }
        if service_deadline {
            workflow["serviceDeadline"] = json!({"seconds":3600,"next":"escalate"});
            workflow["steps"]["escalate"] = json!({"type":"finish","outcome":"late"});
            workflow["outcomes"]["late"] = json!({"type":"null"});
        }
        let definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();
        let issuer = support::issuer().await;
        let products = MockServer::start().await;
        let token = MockServer::start().await;
        let mut config = support::config(root.path(), &issuer, &products.uri(), &products.uri());
        let mut authorization = config.connections["applications"]
            .authorization()
            .unwrap()
            .clone();
        authorization.token_endpoint = format!("{}/token", token.uri()).parse().unwrap();
        authorization.resource = "urn:example:casework".into();
        authorization.scopes = vec!["casework:review".into()];
        config.connections.insert(
            "review".into(),
            ConnectionConfig::CaseworkReviewProducer(CaseworkConnectionConfig {
                maximum_concurrent_calls: None,
                base_url: products.uri().parse().unwrap(),
                authorization,
                profile: "coordinator-producer".into(),
                producer: "coordinator".into(),
                completion: None,
                result_check_seconds: None,
                request_link: None,
            }),
        );
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token":"fixture-token","token_type":"Bearer","expires_in":40,
                "issued_token_type":"urn:ietf:params:oauth:token-type:access_token"
            })))
            .mount(&token)
            .await;
        let adapters = Arc::new(HttpAdapters::new(&config).unwrap());
        let binding = adapters.binding_digest_for(&definition.workflow);
        let url =
            std::env::var("COORDINATOR_TEST_DATABASE_URL").expect("disposable PostgreSQL required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
        store.migrate().await.unwrap();
        let run = store
            .admit(
                &definition,
                fixture["input"].clone(),
                "producer",
                "submit-once",
                &binding,
            )
            .await
            .unwrap();
        Self {
            _root: root,
            _issuer: issuer,
            _token: token,
            products,
            config,
            fixture,
            fields,
            adapters,
            store,
            url,
            namespace,
            run,
            binding,
        }
    }

    /// Serve the example with a signed start trigger, then start its run from
    /// one submission. Activation supplies the ledger that the route checks.
    async fn submitted_by_event() -> (Self, axum::Router, Value) {
        let mut h = Self::start().await;
        let root = h._root.path().to_owned();
        let example = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples/revise-application");
        let authored = root.join("project");
        std::fs::create_dir(&authored).unwrap();
        for name in ["functions.rhai", "procedure.bpmn"] {
            std::fs::copy(example.join(name), authored.join(name)).unwrap();
        }
        let trigger = json!({"submitted":{
            "source":"registry","eventType":SUBMITTED,"dataSchema":EVENT_SCHEMA,
            "event":{"type":"object","required":["data"],"properties":{"data":{
                "type":"object","required":["recordId"],
                "properties":{"recordId":{"type":"string","format":"uuid"}}}}},
            "input":{"type":"fields","fields":{
                "applicationId":{"type":"input","path":"/data/recordId"}}}}});
        let workflow = std::fs::read_to_string(example.join("workflow.yaml")).unwrap();
        let start = "\nworkflow:\n";
        assert_eq!(workflow.matches(start).count(), 1);
        std::fs::write(
            authored.join("workflow.yaml"),
            workflow.replace(start, &format!("{start}  eventTriggers: {trigger}\n")),
        )
        .unwrap();
        let digest = deployment::package(&authored, &root.join("package")).unwrap();

        let role = format!("coord_correction_{}", Uuid::new_v4().simple());
        h.sql(&format!(
            "CREATE ROLE {role} LOGIN PASSWORD 'fixture' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
        ))
        .await;
        let mut runtime_url = url::Url::parse(&h.url).unwrap();
        runtime_url.set_username(&role).unwrap();
        runtime_url.set_password(Some("fixture")).unwrap();
        support::private_file(&root.join("runtime-url"), runtime_url.as_str().as_bytes());
        support::private_file(&root.join("migration-url"), h.url.as_bytes());
        for (name, byte) in [("state-key", 71), ("admission-key", 72), ("audit-key", 73)] {
            support::private_file(&root.join(name), &[byte; 32]);
        }
        support::private_file(&root.join("event-key"), &EVENT_KEY);
        let mut document = h.config.document().unwrap();
        document["database"] = json!({"runtimeUrlRef":"secret:file/runtime-url",
            "migrationUrlRef":"secret:file/migration-url","transport":"loopback-plaintext"});
        document["eventSources"] = json!({"registry":{"source":EVENT_SOURCE,"triggers":{
            "revise-application":{"submitted":{"hmacSha256KeyRef":"secret:file/event-key"}}}}});
        document["deployment"] = json!({"databaseId":"correction-event","runtimeRole":role,
            "operatorProfiles":[],"recoveryProfiles":[],
            "workflows":{"revise-application":{
                "package":{"root":root.join("package"),"expectedDigest":digest},
                "startingProfiles":[],"operatorProfiles":["office"],"recoveryProfiles":["office"]}},
            "listener":{"bind":"127.0.0.1:0","tlsTermination":"loopback-plaintext"},
            "authentication":{
                "issuers":{"main":{"issuer":h._issuer.issuer(),"audience":"urn:coordinator:correction",
                    "scopeClaim":"scope","jwksSource":{"type":"uri","uri":h._issuer.jwks_uri()},
                    "allowedClients":"from-access-profiles"}},
                "accessProfiles":{"office":{"actsAs":"operator","requesterClients":["office"],
                    "subjects":["officer"],"requiredScopes":["coordinator:operate"]}}},
            "auditFile":root.join("audit/events.jsonl"),"auditKeyRef":"secret:file/audit-key",
            "activeStateKey":1,"stateKeys":{"1":{"keyRef":"secret:file/state-key"}},
            "admissionKeyRef":"secret:file/admission-key"});
        support::private_file(
            &root.join("runtime.yaml"),
            serde_norway::to_string(&document).unwrap().as_bytes(),
        );
        let runtime = RuntimeConfig::load(&root.join("runtime.yaml")).unwrap();
        let served = deployment::config(&runtime).unwrap();
        let workflows = deployment::load_workflows(served).unwrap();
        let migration = deployment::open_ctl(&runtime, true).await.unwrap();
        deployment::apply(&migration, &runtime, &workflows, &[], None)
            .await
            .unwrap();
        drop(migration);

        h.store = deployment::open(&runtime, false).await.unwrap();
        h.adapters = Arc::new(HttpAdapters::new(&runtime).unwrap());
        h.namespace = runtime.namespace.clone();
        let definition = &workflows.get("revise-application").unwrap().definition;
        h.binding = h.adapters.binding_digest_for(&definition.workflow);
        let authenticator = served
            .authenticator(&runtime.secret_providers, runtime.development.as_ref())
            .await
            .unwrap();
        let app = http::router(HttpState {
            store: h.store.clone(),
            recovery_only: false,
            workflows: Arc::new(workflows),
            authenticator: Arc::new(authenticator),
            adapters: h.adapters.clone(),
            runtime: Arc::new(runtime.clone()),
        });
        let submission = event(SUBMITTED);
        let (status, run) = deliver(&app, &submission).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        h.run = run.unwrap();
        (h, app, submission)
    }

    async fn restart(&mut self) {
        self.store = Arc::new(Store::connect(&self.url, &self.namespace).await.unwrap());
    }

    async fn tick(&self) -> bool {
        Worker::new(self.store.clone(), self.adapters.clone())
            .tick()
            .await
            .unwrap()
    }

    async fn advance(&self, target: &str) {
        assert!(self.tick().await);
        let status = self.store.status(self.run).await.unwrap();
        assert_eq!(
            status.step, target,
            "state {}, reason {:?}",
            status.state, status.failure_code
        );
    }

    async fn sql(&self, sql: &str) {
        execute(&self.url, &self.namespace, sql).await;
    }

    async fn read(&self, turn: usize) {
        let submitted = if turn == 0 {
            None
        } else {
            Some(database_now(&self.url).await)
        };
        self.read_at(turn, submitted).await;
    }

    async fn read_at(&self, turn: usize, at: Option<chrono::DateTime<chrono::Utc>>) {
        self.read_during(turn, at, || ()).await;
    }

    /// Run `during` after the product receives the read and before it answers.
    async fn read_during(
        &self,
        turn: usize,
        at: Option<chrono::DateTime<chrono::Utc>>,
        during: impl Fn() + Send + Sync + 'static,
    ) {
        // The offline example uses JSON-LD. The BReg HTTP client requests
        // the ordinary JSON representation, which excludes the context.
        let url = self.url.clone();
        let [_, submitted_at] = self.fields;
        let mut value = self.fixture["replies"]["read-application"][turn]["value"].clone();
        value.as_object_mut().unwrap().remove("@context");
        Mock::given(method("GET")).and(path(format!("/v1/records/applications/{}",self.fixture["input"]["applicationId"].as_str().unwrap())))
            .respond_with(move |_: &Request| {
                during();
                let mut record = value.clone();
                if turn > 0 {
                    let submitted = at.unwrap_or_else(|| during_request(database_now(&url)));
                    record["data"]["domainData"][submitted_at] = json!(submitted);
                }
                response(200, record)
                    .insert_header("etag", "\"breg-record-000000000001\"")
                    .insert_header("link", "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/permit-application>; rel=\"describedby\"")
            })
            .up_to_n_times(1).expect(1).mount(&self.products).await;
    }

    async fn submit(&self, turn: usize, lose: bool) -> (Value, String, Vec<u8>) {
        self.submit_to(
            turn,
            lose,
            if lose {
                "request-review"
            } else {
                "await-review"
            },
        )
        .await
    }

    async fn submit_to(&self, turn: usize, lose: bool, target: &str) -> (Value, String, Vec<u8>) {
        let accepted = self.fixture["replies"]["request-review"][turn]["value"].clone();
        Mock::given(method("POST"))
            .and(path("/v1/review-requests"))
            .respond_with(move |req: &Request| {
                let request: ReviewCreateRequest = serde_json::from_slice(&req.body).unwrap();
                let mut answer = accepted.clone();
                if !lose {
                    answer["submissionDigest"] =
                        json!(
                            submission_digest("coordinator", &request.subject.source, &request)
                                .unwrap()
                        );
                }
                response(201, answer)
            })
            .up_to_n_times(1)
            .expect(1)
            .mount(&self.products)
            .await;
        self.advance(target).await;
        let request = self
            .products
            .received_requests()
            .await
            .unwrap()
            .pop()
            .unwrap();
        let body: ReviewCreateRequest = serde_json::from_slice(&request.body).unwrap();
        let mut result = self.fixture["waits"]["await-review"]["values"][turn].clone();
        let now = database_now(&self.url).await;
        result["completedAt"] = json!(now.to_rfc3339_opts(chrono::SecondsFormat::Micros, true));
        result["availableUntil"] = json!(now + chrono::Duration::days(30));
        result["submissionDigest"] =
            json!(submission_digest("coordinator", &body.subject.source, &body).unwrap());
        (
            result,
            request.headers["idempotency-key"]
                .to_str()
                .unwrap()
                .to_owned(),
            request.body,
        )
    }

    async fn reply(&self, current: &Value, reply: &Value) {
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/review-requests/{}/result",
                current["requestId"].as_str().unwrap()
            )))
            .respond_with(response(200, reply.clone()))
            .up_to_n_times(1)
            .expect(1)
            .mount(&self.products)
            .await;
    }

    async fn first_correction(&self) -> (Value, String) {
        let (first, key) = self.first_answer().await;
        self.advance("read-application").await;
        (first, key)
    }

    async fn first_answer(&self) -> (Value, String) {
        self.read(0).await;
        self.advance("request-review").await;
        let (first, key, _) = self.submit(0, false).await;
        self.reply(&first, &first).await;
        self.advance("decide").await;
        (first, key)
    }

    /// Wait for a correction whose 14 days end on the run's thirtieth day.
    /// Only the admission moves: the product sets the wait's own limit.
    async fn correction_ending_with_the_run(&self) {
        let (first, _) = self.first_answer().await;
        let decided = first["completedAt"].as_str().unwrap();
        self.sql(&format!(
            "UPDATE {{schema}}.runs SET admitted_at='{decided}'::timestamptz-interval '16 days',
               deadline_at='{decided}'::timestamptz+interval '14 days'"
        ))
        .await;
        self.advance("read-application").await;
        let status = self.store.inspect(self.run, &self.binding).await.unwrap();
        let decided = chrono::DateTime::parse_from_rfc3339(decided).unwrap();
        assert_eq!(
            status.waits[0].timeout_at,
            decided + chrono::Duration::days(14)
        );
        assert_eq!(status.waits[0].timeout_at, status.run.deadline_at);
        assert_eq!(
            status.run.deadline_at,
            status.run.admitted_at + chrono::Duration::days(30)
        );
    }

    /// Move the run and its wait into the past together, keeping the tie.
    async fn reach_the_shared_deadline(&self) {
        self.sql(SHARED_DEADLINE).await;
    }

    async fn assert_only_the_whole_run_duty(&mut self) {
        let requests = self.products.received_requests().await.unwrap();
        assert_eq!(posts(&requests, "/v1/review-requests"), 1);
        assert_eq!(posts(&requests, "/v1/messages"), 0);
        let mut recorded = None;
        // The second pass follows another restart. It must change nothing.
        for _ in 0..2 {
            let ended = self.store.inspect(self.run, &self.binding).await.unwrap();
            assert_eq!(
                ended.run.state, "expired",
                "at {}, reason {:?}, waits {:?}",
                ended.run.step, ended.run.failure_code, ended.waits
            );
            assert_eq!(ended.run.failure_code.as_deref(), Some("deadline-reached"));
            assert_eq!(ended.run.outcome, None);
            assert!(ended.waits.is_empty());
            assert!(ended.steps.iter().all(|s| s.step != "correction-overdue"));
            let duty = ended.follow_up.unwrap();
            assert_eq!(duty.office, "permits");
            assert_eq!(
                duty.work,
                "Check the application and any outstanding review before arranging further work."
            );
            assert_eq!(*recorded.get_or_insert(duty.recorded_at), duty.recorded_at);
            assert_eq!(self.count("run_work").await, 1);
            self.restart().await;
            assert!(!self.tick().await);
        }
        assert_eq!(
            requests.len(),
            self.products.received_requests().await.unwrap().len()
        );
    }

    async fn assert_still_waiting_for_a_revision(&self) {
        let waiting = self.store.inspect(self.run, &self.binding).await.unwrap();
        assert_eq!(waiting.run.failure_code, None);
        assert_eq!(waiting.run.state, "running");
        assert_eq!(waiting.waits[0].completion, "revision");
        let due = waiting.run.next_due_at.unwrap();
        assert!(due <= waiting.waits[0].timeout_at);
    }

    async fn count(&self, table: &str) -> i64 {
        database(&self.url)
            .await
            .query_one(
                &format!("SELECT count(*) FROM {}.{table}", self.namespace),
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }
}

const SHARED_DEADLINE: &str = "
    UPDATE {schema}.runs SET admitted_at=transaction_timestamp()-interval '30 days',
      deadline_at=transaction_timestamp();
    UPDATE {schema}.completion_waits w SET timeout_at=r.deadline_at,
      started_at=r.deadline_at-interval '14 days',not_before=r.deadline_at
      FROM {schema}.runs r WHERE r.run_id=w.run_id;
    UPDATE {schema}.jobs SET next_attempt_at=transaction_timestamp() WHERE state='pending'";

const SUBMITTED: &str = "application-submitted-v1";
const CORRECTED: &str = "application-corrected-v1";
const EVENT_SCHEMA: &str = "urn:example:permit-application:v1";
const EVENT_SOURCE: &str = "urn:registrystack:registry:permit-register:instance:local";
const EVENT_KEY: [u8; 32] = [0x5a; 32];

/// Install the example for a register that uses other names and codes. Its
/// records also carry the example's names, with values that would hold every
/// correction.
fn rename_fields(example: &Path, root: &Path, fixture: &mut Value, to: Fields) -> PathBuf {
    let project = root.join("renamed");
    std::fs::create_dir(&project).unwrap();
    std::fs::copy(
        example.join("procedure.bpmn"),
        project.join("procedure.bpmn"),
    )
    .unwrap();
    for (file, changes) in [
        (
            "workflow.yaml",
            vec![
                ("statusField: status\n", format!("statusField: {}\n", to[0])),
                (
                    "submittedAtField: submittedAt\n",
                    format!(
                        "submittedAtField: {}\n      statuses: {{submitted: {LODGED}, draft: IN_PREP}}\n",
                        to[1]
                    ),
                ),
            ],
        ),
        (
            "functions.rhai",
            vec![(
                "domainData.status != \"submitted\"",
                format!("domainData.{} != \"{LODGED}\"", to[0]),
            )],
        ),
    ] {
        let mut source = std::fs::read_to_string(example.join(file)).unwrap();
        for (from, to) in changes {
            assert_eq!(source.matches(from).count(), 1, "{from:?} in {file}");
            source = source.replace(from, &to);
        }
        std::fs::write(project.join(file), source).unwrap();
    }
    for reply in fixture["replies"]["read-application"]
        .as_array_mut()
        .unwrap()
    {
        let data = reply["value"]["data"]["domainData"]
            .as_object_mut()
            .unwrap();
        for (from, to) in EXAMPLE.into_iter().zip(to) {
            if let Some(value) = data.remove(from) {
                data.insert(to.into(), value);
            }
        }
        assert_eq!(data[to[0]], "submitted");
        data[to[0]] = json!(LODGED);
        data.insert("status".into(), json!("draft"));
        data.insert("submittedAt".into(), json!("2999-01-01T00:00:00Z"));
    }
    project
}

/// A register event. Two calls differ only in type and event identity.
fn event(kind: &str) -> Value {
    let id = Uuid::new_v4().to_string();
    json!({"id":id,"type":kind,"source":EVENT_SOURCE,"time":"2026-12-01T09:00:00.123Z",
        "subject":{"recordReference":"sha256:synthetic-record","recordRevision":2},
        "dataschema":EVENT_SCHEMA,
        "data":{"recordType":"permit-application","recordId":support::RECORD,"revision":2,
            "trigger":"patched","packageRevision":"sha256:synthetic","values":{}},
        "causation":{"root":id,"hop":0}})
}

/// Sign now and deliver to the workflow's one start trigger.
async fn deliver(app: &axum::Router, event: &Value) -> (StatusCode, Option<Uuid>) {
    let body = registry_platform_canonical_json::canonicalize_json(event).unwrap();
    let id = event["id"].as_str().unwrap();
    let timestamp: u64 = chrono::Utc::now().timestamp().try_into().unwrap();
    let keys = DeliveryKeys::new(DeliveryKey::new(&EVENT_KEY).unwrap(), None).unwrap();
    let request = HttpRequest::post("/v1/events/revise-application/submitted")
        .header("content-type", "application/json")
        .header("webhook-id", id)
        .header("webhook-timestamp", timestamp.to_string())
        .header(
            "webhook-signature",
            sign(&keys, id, timestamp, &body).unwrap(),
        )
        .body(axum::body::Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let run = response
        .headers()
        .get("x-coordinator-run-id")
        .map(|run| Uuid::parse_str(run.to_str().unwrap()).unwrap());
    (response.status(), run)
}

async fn database(url: &str) -> tokio_postgres::Client {
    let (client, driver) = tokio_postgres::connect(url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { driver.await.unwrap() });
    client
}

// The worker bounds a resubmission with the database clock. A timestamp
// from the host can be in the future on a separate database server.
async fn database_now(url: &str) -> chrono::DateTime<chrono::Utc> {
    database(url)
        .await
        .query_one("SELECT clock_timestamp()", &[])
        .await
        .unwrap()
        .get(0)
}

// Wiremock's responder is synchronous. Commit this change while the GET
// is in flight, before returning its response to the worker.
fn during_request<T: Send>(work: impl std::future::Future<Output = T> + Send) -> T {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(work)
            })
            .join()
            .unwrap()
    })
}

async fn execute(url: &str, namespace: &str, sql: &str) {
    database(url)
        .await
        .batch_execute(&sql.replace("{schema}", namespace))
        .await
        .unwrap();
}

fn posts(requests: &[Request], path: &str) -> usize {
    requests
        .iter()
        .filter(|r| r.method.as_str() == "POST" && r.url.path() == path)
        .count()
}

#[tokio::test]
async fn a_mismatched_first_read_never_submits_a_review() {
    let h = Journey::configured(false, false, "00000000-0000-4000-8000-000000000002").await;
    h.read(0).await;
    h.advance("read-application").await;
    let status = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(status.run.failure_code.as_deref(), Some("invalid-response"));
    assert!(status.effects.is_empty());
    assert!(!h.tick().await);
    assert_eq!(h.products.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn correction_rejects_a_reused_request_or_result_after_restart() {
    let mut h = Journey::start().await;
    let (first, key1) = h.first_correction().await;
    h.read(1).await;
    h.advance("request-review").await;
    let (second, key2, _) = h.submit(1, false).await;
    h.reply(&second, &second).await;
    h.advance("decide").await;
    h.advance("read-application").await;
    h.read(2).await;
    h.advance("request-review").await;
    h.restart().await;
    let original = h.fixture["replies"]["request-review"][2]["value"]["requestId"].clone();
    h.fixture["replies"]["request-review"][2]["value"]["requestId"] = first["requestId"].clone();
    let (_, key3, command) = h.submit_to(2, false, "request-review").await;
    assert_ne!(key3, key1);
    assert_ne!(key3, key2);
    let held = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(held.run.failure_code.as_deref(), Some("invalid-response"));
    assert!(held.run.uncertain);
    assert!(held.waits.is_empty());
    assert!(!h.tick().await);
    h.restart().await;
    h.store.retry_same(h.run, &h.binding).await.unwrap();
    h.fixture["replies"]["request-review"][2]["value"]["requestId"] = original;
    let (mut third, retry, sent) = h.submit(2, false).await;
    assert_eq!((retry, sent), (key3, command));
    h.restart().await;
    third["resultId"] = first["resultId"].clone();
    h.reply(&third, &third).await;
    h.advance("await-review").await;
    let held = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(held.run.failure_code.as_deref(), Some("invalid-response"));
    assert_eq!(held.waits.len(), 1);
    assert!(!h.tick().await);
    h.products.verify().await;
}

#[tokio::test]
async fn a_decision_before_resubmission_holds_but_an_on_time_result_can_be_read_late() {
    let mut h = Journey::start().await;
    h.first_correction().await;
    h.read(1).await;
    h.advance("request-review").await;
    let (second, _, _) = h.submit(1, false).await;
    h.reply(&second, &second).await;
    h.advance("decide").await;
    h.advance("read-application").await;
    h.read(2).await;
    h.advance("request-review").await;
    let (third, _, _) = h.submit(2, false).await;
    h.restart().await;
    let mut stale = third.clone();
    stale["completedAt"] = json!(chrono::Utc::now() - chrono::Duration::days(1));
    h.reply(&third, &stale).await;
    h.advance("await-review").await;
    let held = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(held.run.failure_code.as_deref(), Some("invalid-response"));
    assert_eq!(held.waits.len(), 1);
    assert!(!h.tick().await);

    // An invalid response cannot consume the result identity. Observe the
    // corrected receipt after the local limit, without submitting again.
    h.store.retry_same(h.run, &h.binding).await.unwrap();
    h.sql(
        "UPDATE {schema}.completion_waits SET started_at=clock_timestamp()-interval '1 hour',
           not_before=clock_timestamp(),timeout_at=clock_timestamp();
           UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'",
    )
    .await;
    h.reply(&third, &third).await;
    h.advance("decide").await;
    h.advance("notify").await;
    h.products.verify().await;
}

#[tokio::test]
async fn two_corrections_recover_the_same_request_and_notify_once() {
    two_corrections_and_one_notice(Journey::start().await).await;
}

#[tokio::test]
async fn two_corrections_follow_the_names_the_register_uses() {
    let h = Journey::installed(false, true, support::RECORD, RENAMED, None).await;
    two_corrections_and_one_notice(h).await;
}

#[tokio::test]
async fn a_submission_time_under_the_example_name_never_replaces_the_selected_one() {
    let turn = "/replies/read-application/1/value/data/domainData";
    for selected in [true, false] {
        let mut h = Journey::installed(false, true, support::RECORD, RENAMED, None).await;
        h.first_correction().await;
        let now = database_now(&h.url).await;
        let data = h.fixture.pointer_mut(turn).unwrap();
        data["submittedAt"] = json!(now);
        let at = if selected {
            // The selected time is not credible yet.
            now + chrono::Duration::hours(1)
        } else {
            // The register gives no selected time at all.
            data.as_object_mut().unwrap().remove("lodgedOn").unwrap();
            h.fields = EXAMPLE;
            now
        };
        h.read_at(1, Some(at)).await;
        h.advance("read-application").await;
        h.assert_still_waiting_for_a_revision().await;
        h.products.verify().await;
    }
}

#[tokio::test]
async fn an_unknown_or_withheld_status_keeps_waiting_until_the_register_proves_a_submission() {
    let status = "/replies/read-application/1/value/data/domainData/lifecycle";
    // The conventional name is only another unknown code for this register.
    for unproven in [json!("ARCHIVED"), json!("submitted"), Value::Null] {
        let mut h = Journey::installed(false, true, support::RECORD, RENAMED, None).await;
        h.first_correction().await;
        *h.fixture.pointer_mut(status).unwrap() = unproven;
        h.read(1).await;
        h.advance("read-application").await;
        h.assert_still_waiting_for_a_revision().await;

        // The next check finds the mapped code after a restart.
        *h.fixture.pointer_mut(status).unwrap() = json!(LODGED);
        h.restart().await;
        h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp(); UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
        h.read(1).await;
        h.advance("request-review").await;
        h.products.verify().await;
    }
}

async fn two_corrections_and_one_notice(mut h: Journey) {
    let deadline = h.store.status(h.run).await.unwrap().deadline_at;
    let (first, key1) = h.first_correction().await;
    // The person hasn't changed the record yet. No task may be opened.
    h.read(0).await;
    h.advance("read-application").await;
    h.restart().await;
    assert!(!h.tick().await);
    let inspection = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(inspection.waits[0].completion, "revision");
    assert_eq!(inspection.waits[0].observations, 1);
    h.store
        .wake(
            "review",
            Uuid::parse_str(first["requestId"].as_str().unwrap()).unwrap(),
        )
        .await
        .unwrap();
    assert!(!h.tick().await);
    h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp(); UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    h.read(1).await;
    h.advance("request-review").await;
    let (_, key2, body) = h.submit(1, true).await;
    assert_ne!(key1, key2);
    assert!(h.store.status(h.run).await.unwrap().uncertain);
    h.restart().await;
    h.store.retry_same(h.run, &h.binding).await.unwrap();
    let (second, retry, sent) = h.submit(1, false).await;
    assert_eq!(retry, key2);
    assert_eq!(sent, body);
    h.reply(&second, &second).await;
    h.advance("decide").await;
    h.advance("read-application").await;
    // A delayed source response for revision 1 cannot displace revision 2.
    h.read(0).await;
    h.advance("read-application").await;
    let stale = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(stale.run.failure_code.as_deref(), Some("invalid-response"));
    assert_eq!(stale.waits[0].completion, "revision");
    assert!(stale.recovery.retry_allowed);
    h.restart().await;
    h.store.retry_same(h.run, &h.binding).await.unwrap();
    h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp(); UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    h.read(2).await;
    h.advance("request-review").await;
    let (third, key3, _) = h.submit(2, false).await;
    assert_ne!(key1, key3);
    assert_ne!(key2, key3);
    h.restart().await;
    // Even an authoritative HTTP 200 for an older request cannot settle
    // the current wait. A retry must still read the third request.
    h.reply(&third, &first).await;
    h.advance("await-review").await;
    let held = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(held.run.failure_code.as_deref(), Some("invalid-response"));
    assert_eq!(held.waits.len(), 1);
    h.store.retry_same(h.run, &h.binding).await.unwrap();
    h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp(); UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    h.reply(&third, &third).await;
    h.advance("decide").await;
    h.advance("notify").await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .and(wiremock::matchers::body_partial_json(json!({
            "data": {"reviewedRevision":"3","reviewResult":third["resultId"]}
        })))
        .respond_with(response(202, support::receipt()))
        .expect(1)
        .mount(&h.products)
        .await;
    h.advance("approved").await;
    h.advance("approved").await;
    for result in [&first, &second, &third, &third] {
        h.store
            .wake(
                "review",
                Uuid::parse_str(result["requestId"].as_str().unwrap()).unwrap(),
            )
            .await
            .unwrap();
    }
    assert!(!h.tick().await);
    let finished = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(finished.run.deadline_at, deadline);
    assert_eq!(finished.run.state, "finished");
    assert!(finished.waits.is_empty());
    assert_eq!(
        finished
            .steps
            .iter()
            .find(|s| s.step == "decide")
            .unwrap()
            .generation,
        3
    );
    h.products.verify().await;
}

/// A correction runs its steps again as new sends. The record of the round
/// before goes with its command. This one cannot be read, so it would hold the
/// second request if it stayed.
#[tokio::test]
async fn a_correction_forgets_the_send_of_the_round_before() {
    let h = Journey::installed(false, false, support::RECORD, EXAMPLE, None).await;
    h.read(0).await;
    h.advance("request-review").await;
    let (first, key, _) = h.submit(0, false).await;
    h.sql("UPDATE {schema}.jobs SET sent='{}' WHERE step='request-review' AND sent IS NOT NULL")
        .await;
    h.reply(&first, &first).await;
    h.advance("decide").await;
    h.advance("read-application").await;
    h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp(); UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    h.read(1).await;
    h.advance("request-review").await;
    let (_, next_key, _) = h.submit(1, false).await;
    assert_ne!(key, next_key);
}

/// A retained definition without a correction window gives the applicant until
/// the case ends, also when that is more than a year away.
#[tokio::test]
async fn a_correction_without_a_window_lasts_as_long_as_its_case() {
    for years in [None, Some(2)] {
        let mut h = Journey::installed(false, false, support::RECORD, EXAMPLE, years).await;
        let _ = h.first_correction().await;
        let waiting = h.store.inspect(h.run, &h.binding).await.unwrap();
        assert_eq!(waiting.waits[0].timeout_at, waiting.run.deadline_at);
        let length = waiting.run.deadline_at - waiting.run.admitted_at;
        if years.is_none() {
            assert_eq!(length, chrono::Duration::days(30));
        } else {
            assert!(length > chrono::Duration::days(729), "{length}");
            // The applicant answers after four hundred days.
            h.sql("UPDATE {schema}.runs SET admitted_at=admitted_at-interval '400 days',
                     deadline_at=deadline_at-interval '400 days';
                   UPDATE {schema}.completion_waits SET started_at=started_at-interval '400 days',
                     timeout_at=timeout_at-interval '400 days',not_before=not_before-interval '400 days'")
                .await;
            h.restart().await;
        }
        h.sql("UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'")
            .await;
        h.read(1).await;
        h.advance("request-review").await;
    }
}

#[tokio::test]
async fn service_deadline_ends_the_revision_wait_after_restart() {
    let mut h = Journey::configured(true, true, support::RECORD).await;
    let _ = h.first_correction().await;
    h.read(0).await;
    h.advance("read-application").await;
    let waiting = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(
        waiting.waits[0].timeout_at,
        waiting.run.admitted_at + chrono::Duration::hours(1)
    );
    h.sql("UPDATE {schema}.runs SET service_deadline_at=clock_timestamp()-interval '1 second';
           UPDATE {schema}.completion_waits w SET timeout_at=r.service_deadline_at FROM {schema}.runs r WHERE r.run_id=w.run_id;
           UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    h.restart().await;
    let before = h.products.received_requests().await.unwrap().len();
    h.advance("escalate").await;
    h.advance("escalate").await;
    let finished = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(finished.run.outcome.as_deref(), Some("late"));
    assert!(finished.waits.is_empty());
    assert_eq!(before, h.products.received_requests().await.unwrap().len());
}

#[tokio::test]
async fn correction_availability_retries_preserve_the_read_floor_and_attempt_count() {
    let mut h = Journey::start().await;
    h.first_correction().await;
    Mock::given(method("GET"))
        .respond_with(response(503, json!({})))
        .expect(10)
        .mount(&h.products)
        .await;
    for attempt in 1..=10 {
        h.advance("read-application").await;
        let status = h.store.inspect(h.run, &h.binding).await.unwrap();
        let read = status
            .steps
            .iter()
            .find(|s| s.step == "read-application")
            .unwrap();
        assert_eq!(read.attempt, attempt);
        if attempt < 10 {
            assert!(read.next_due_at.unwrap() >= status.waits[0].not_before);
            h.restart().await;
            h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp(); UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
        } else {
            assert_eq!(status.run.state, "failed");
            assert!(status.recovery.retry_allowed);
        }
    }
    h.products.verify().await;
}

#[tokio::test]
async fn a_failed_final_observation_cannot_establish_a_decision_timeout() {
    let mut h = Journey::configured(false, true, support::RECORD).await;
    h.read(0).await;
    h.advance("request-review").await;
    let (mut result, _, _) = h.submit(0, false).await;
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 second',started_at=clock_timestamp()-interval '1 hour'").await;
    let timeout = h.store.inspect(h.run, &h.binding).await.unwrap().waits[0].timeout_at;
    Mock::given(method("GET"))
        .respond_with(response(503, json!({})))
        .up_to_n_times(1)
        .expect(1)
        .mount(&h.products)
        .await;
    h.advance("await-review").await;
    h.restart().await;
    assert!(!h.tick().await);
    h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp(); UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    result["completedAt"] = json!(timeout);
    result["availableUntil"] = json!(timeout + chrono::Duration::days(30));
    h.reply(&result, &result).await;
    h.advance("decide").await;
    h.products.verify().await;
}

#[tokio::test]
async fn delayed_final_read_uses_only_the_pinned_decision_cutoff() {
    for (cutoff, service, offset, expected) in [
        (false, false, 1, "decide"),
        (true, false, -1, "decide"),
        (true, false, 0, "decide"),
        (true, false, 1, "review-timed-out"),
        (true, true, 1, "escalate"),
    ] {
        let mut h = Journey::configured(service, cutoff, support::RECORD).await;
        h.read(0).await;
        h.advance("request-review").await;
        let (mut result, _, _) = h.submit(0, false).await;
        // A worker outage delays the final read. Freeze both clocks on
        // the same persisted instant when the service deadline wins.
        h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 minute',started_at=clock_timestamp()-interval '1 hour';
               UPDATE {schema}.runs r SET service_deadline_at=w.timeout_at FROM {schema}.completion_waits w WHERE r.run_id=w.run_id AND r.service_deadline_at IS NOT NULL").await;
        let timeout = h.store.inspect(h.run, &h.binding).await.unwrap().waits[0].timeout_at;
        result["completedAt"] = json!(timeout + chrono::Duration::microseconds(offset));
        result["availableUntil"] = json!(timeout + chrono::Duration::days(30));
        h.restart().await;
        h.reply(&result, &result).await;
        h.advance(expected).await;
        assert!(h
            .store
            .inspect(h.run, &h.binding)
            .await
            .unwrap()
            .waits
            .is_empty());
    }
}

#[tokio::test]
async fn late_result_cannot_resume_a_corrected_run() {
    let mut h = Journey::start().await;
    let _ = h.first_correction().await;
    h.read(1).await;
    h.advance("request-review").await;
    let (second, _, _) = h.submit(1, false).await;
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()-interval '1 second'")
        .await;
    h.restart().await;
    let count = h.products.received_requests().await.unwrap().len();
    h.store
        .wake(
            "review",
            Uuid::parse_str(second["requestId"].as_str().unwrap()).unwrap(),
        )
        .await
        .unwrap();
    // Expiry is handled before dispatch. There is no product attempt.
    assert!(!h.tick().await);
    let expired = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(expired.run.state, "expired");
    assert_eq!(
        expired.run.failure_code.as_deref(),
        Some("deadline-reached")
    );
    assert!(expired.waits.is_empty());
    assert!(!h.tick().await);
    assert_eq!(count, h.products.received_requests().await.unwrap().len());
}

#[tokio::test]
async fn correction_timeout_survives_a_failed_final_read_and_worker_restart() {
    let mut h = Journey::start().await;
    let (first, _) = h.first_correction().await;
    let status = h.store.inspect(h.run, &h.binding).await.unwrap();
    let requested =
        chrono::DateTime::parse_from_rfc3339(first["completedAt"].as_str().unwrap()).unwrap();
    assert_eq!(
        status.waits[0].timeout_at,
        requested + chrono::Duration::days(14)
    );
    let deadline = status.run.deadline_at;
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 minute',started_at=clock_timestamp()-interval '14 days 1 minute'").await;
    Mock::given(method("GET"))
        .respond_with(response(503, json!({})))
        .up_to_n_times(1)
        .expect(1)
        .mount(&h.products)
        .await;
    h.advance("read-application").await;
    let status = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(status.waits[0].observations, 1);
    assert!(status.run.outcome.is_none());
    h.restart().await;
    assert!(!h.tick().await);
    h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp(); UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    h.read(0).await;
    h.advance("correction-overdue").await;
    h.advance("correction-overdue").await;
    let status = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(status.run.outcome.as_deref(), Some("correction-overdue"));
    assert_eq!(status.run.deadline_at, deadline);
    assert_eq!(status.follow_up.unwrap().office, "permits");
    assert!(status.waits.is_empty());
    h.products.verify().await;
}

/// The read of a correction has its own spacing. A lapse waits at least that
/// long, so that ten reads that each stop the worker end with a person.
#[tokio::test]
async fn a_correction_read_that_stops_every_worker_needs_a_person_after_ten() {
    let h = Journey::start().await;
    h.first_correction().await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let arrived = entered.clone();
    Mock::given(method("GET"))
        .respond_with(move |_: &Request| {
            arrived.notify_one();
            response(200, json!({})).set_delay(std::time::Duration::from_secs(60))
        })
        .mount(&h.products)
        .await;
    for lapse in 1..=10 {
        // Let the time pass until the read is due, for the wait and its step.
        h.sql(
            "UPDATE {schema}.completion_waits w SET not_before=w.not_before-j.pause,read_at=w.read_at-j.pause,
               started_at=w.started_at-j.pause,timeout_at=w.timeout_at-j.pause
             FROM (SELECT run_id,step,GREATEST(next_attempt_at-clock_timestamp(),interval '0') AS pause
                   FROM {schema}.jobs WHERE state='pending') j WHERE j.run_id=w.run_id AND j.step=w.step;
             UPDATE {schema}.jobs SET next_attempt_at=LEAST(next_attempt_at,clock_timestamp()) WHERE state='pending'",
        )
        .await;
        tokio::select! {
            () = entered.notified() => {}
            worked = h.tick() => panic!("no read was due at lapse {lapse}: {worked}"),
        }
        h.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'").await;
        assert!(!h.tick().await, "only settle the lapse");
        let status = h.store.status(h.run).await.unwrap();
        assert_eq!(status.step, "read-application");
        let expected = if lapse == 10 { "attention" } else { "running" };
        assert_eq!(status.state, expected, "lapse {lapse}");
        assert_eq!(status.failure_code.as_deref(), Some("lease-lapsed"));
    }
}

/// A corrected case with a lost reply, an operator who helps, a restart and a
/// second correction that never comes.
#[tokio::test]
async fn the_history_tells_a_corrected_case_that_ran_out_of_time() {
    let mut h = Journey::start().await;
    h.first_correction().await;
    // A read that finds nothing new is not an entry, and neither is a second
    // request for the same early read.
    h.read(0).await;
    h.advance("read-application").await;
    for _ in 0..2 {
        h.store
            .check_now_owned(h.run, "read-application", &office())
            .await
            .unwrap();
    }
    h.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp(); UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    h.read(1).await;
    h.advance("request-review").await;
    h.submit(1, true).await;
    let lost = h.store.status(h.run).await.unwrap().failure_code.unwrap();
    h.restart().await;
    h.store.retry_same(h.run, &h.binding).await.unwrap();
    let (second, _, _) = h.submit(1, false).await;
    h.reply(&second, &second).await;
    h.advance("decide").await;
    h.advance("read-application").await;
    h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 minute',started_at=clock_timestamp()-interval '14 days 1 minute',not_before=clock_timestamp();
           UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    h.restart().await;
    h.read(1).await;
    h.advance("correction-overdue").await;
    h.advance("correction-overdue").await;

    let told = story::assert_tells_the_state(&h.store, h.run).await;
    let uncertain = format!("call-uncertain request-review ({lost})");
    let stopped = format!("stopped request-review > attention ({lost})");
    assert_eq!(
        told,
        [
            "started read-application (request)",
            "call-accepted read-application > request-review",
            "call-sent request-review",
            "call-accepted request-review > await-review",
            "wait-started await-review",
            "wait-ended await-review (answer)",
            "route-chosen decide > read-application",
            "correction-asked read-application",
            "wait-started read-application",
            "operator-action read-application > check-now",
            "correction-received read-application > request-review",
            "wait-ended read-application (answer)",
            "call-sent request-review",
            &uncertain,
            &stopped,
            "operator-action request-review > retry-same",
            "call-sent request-review",
            "call-accepted request-review > await-review",
            "wait-started await-review",
            "wait-ended await-review (answer)",
            "route-chosen decide > read-application",
            "correction-asked read-application",
            "wait-started read-application",
            "wait-ended read-application (time-limit)",
            "work-opened correction-overdue",
            "ended correction-overdue > finished (correction-overdue)",
        ]
    );
    let entries = story::entries(&h.store, h.run).await;
    let visits = |kind: &str, step: &str| -> Vec<_> {
        entries
            .iter()
            .filter(|entry| entry.kind == kind && entry.step == step)
            .map(|entry| entry.visit)
            .collect()
    };
    assert_eq!(
        visits("call-sent", "request-review"),
        [Some(1), Some(2), Some(2)],
        "the resent call is the same one"
    );
    assert_eq!(visits("wait-ended", "read-application"), [Some(1), Some(2)]);

    // The run has ended at another step, and is still found by the wait that
    // ran out.
    let workflow = h.store.status(h.run).await.unwrap().workflow;
    let now = Utc::now();
    for (step, found) in [("read-application", 1), ("await-review", 0)] {
        let filter = RunListFilter {
            workflow: Some(workflow.clone()),
            ran_out: Some(RanOut::Wait),
            ran_out_step: Some(step.into()),
            ran_out_after: Some(now - chrono::Duration::days(1)),
            ran_out_before: Some(now + chrono::Duration::minutes(1)),
            ..RunListFilter::default()
        };
        let page = h
            .store
            .list_owned_page(10, None, filter, &office(), std::slice::from_ref(&workflow))
            .await
            .unwrap();
        assert_eq!(page.runs.len(), found, "{step}");
    }
}

/// An operator's cancel, which names no withdrawal route in this example.
async fn cancel(store: &Store, run: Uuid) -> registry_coordinator::Result<String> {
    let reason = CoordinatorReason {
        reason_code: CoordinatorReasonCode::RequestWithdrawn,
        operator_reference: None,
    };
    store
        .cancel_owned(run, &office(), &reason)
        .await
        .map(|status| status.state)
}

fn office() -> Actor {
    Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: "officer".into(),
        client_id: "office".into(),
        operator: true,
    }
}

#[tokio::test]
async fn cancel_is_refused_while_the_second_review_may_be_open() {
    let mut h = Journey::start().await;
    h.first_correction().await;
    h.read(1).await;
    h.advance("request-review").await;

    // The second submission is leased, then uncertain, then accepted. The
    // first review's answer is stored throughout and answers none of them.
    let (url, namespace, run) = (h.url.clone(), h.namespace.clone(), h.run);
    let leased = Arc::new(std::sync::Mutex::new(None));
    let observed = leased.clone();
    // An acceptance for another submission leaves this one uncertain.
    let unmatched = h.fixture["replies"]["request-review"][1]["value"].clone();
    Mock::given(method("POST"))
        .and(path("/v1/review-requests"))
        .respond_with(move |_: &Request| {
            *observed.lock().unwrap() = Some(during_request(async {
                let store = Store::connect(&url, &namespace).await.unwrap();
                cancel(&store, run).await
            }));
            response(201, unmatched.clone())
        })
        .up_to_n_times(1)
        .expect(1)
        .mount(&h.products)
        .await;
    h.advance("request-review").await;
    let refused = |answer: registry_coordinator::Result<String>, state: &str| {
        let code = answer.map_err(|error| error.code);
        assert_eq!(code, Err("cancel-refused".to_owned()), "{state}");
    };
    refused(leased.lock().unwrap().take().unwrap(), "leased");
    assert!(h.store.status(h.run).await.unwrap().uncertain);
    refused(cancel(&h.store, h.run).await, "uncertain");
    h.store.retry_same(h.run, &h.binding).await.unwrap();
    let (second, _, _) = h.submit(1, false).await;
    refused(cancel(&h.store, h.run).await, "accepted");
    let kept = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!((kept.run.state.as_str(), kept.waits.len()), ("running", 1));
    assert!(!kept.run.cancel_requested);

    // The second review's own answer releases the cancel.
    h.restart().await;
    h.reply(&second, &second).await;
    h.advance("decide").await;
    h.advance("read-application").await;
    assert_eq!(cancel(&h.store, h.run).await.unwrap(), "cancelled");
    h.products.verify().await;
}

#[tokio::test]
async fn an_overdue_second_submission_is_handed_over_when_cancelled() {
    let mut h = Journey::start().await;
    h.first_correction().await;
    h.read(1).await;
    h.advance("request-review").await;
    h.submit(1, true).await;
    h.restart().await;
    h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
        .await;
    assert_eq!(cancel(&h.store, h.run).await.unwrap(), "expired");
    let ended = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(ended.follow_up.unwrap().office, "permits");
}

#[tokio::test]
async fn a_case_stopped_after_a_correction_links_only_the_review_that_is_open() {
    let (mut shown, mut expected) = (vec![], vec![]);
    for (case, state) in [
        ("not sent", "cancelled"),
        ("refused", "cancelled"),
        ("reply lost", "expired"),
        ("open", "expired"),
    ] {
        let mut h = Journey::start().await;
        let Some(ConnectionConfig::CaseworkReviewProducer(review)) =
            h.config.connections.get_mut("review")
        else {
            unreachable!()
        };
        review.request_link = Some("https://staff.example.test/tasks#requestId={requestId}".into());
        h.first_correction().await;
        h.read(1).await;
        h.advance("request-review").await;
        let mut open = None;
        match case {
            "refused" => {
                Mock::given(method("POST"))
                    .and(path("/v1/review-requests"))
                    .respond_with(
                        ResponseTemplate::new(409)
                            .insert_header("traceparent", support::TRACE)
                            .set_body_raw(
                                json!({
                                    "type":"https://id.registrystack.org/problems/registry-casework/review/submission-conflict",
                                    "title":"Review submission conflict","status":409,"detail":"The same producer, source subject, version, and policy were already submitted with different canonical content.",
                                    "code":"review.submission-conflict",
                                    "traceId":support::TRACE.split('-').nth(1).unwrap()
                                })
                                .to_string(),
                                "application/problem+json",
                            ),
                    )
                    .mount(&h.products)
                    .await;
                h.advance("request-review").await;
                let held = h.store.status(h.run).await.unwrap();
                assert_eq!(held.failure_code.as_deref(), Some("product-refused"));
                assert!(!held.uncertain);
            }
            "reply lost" => {
                h.submit(1, true).await;
            }
            "open" => {
                let (second, _, _) = h.submit(1, false).await;
                open = second["requestId"]
                    .as_str()
                    .map(|id| format!("https://staff.example.test/tasks#requestId={id}"));
                assert!(open.is_some());
            }
            _ => {}
        }
        if state == "expired" {
            h.sql("UPDATE {schema}.runs SET deadline_at=clock_timestamp()")
                .await;
            while h.tick().await {}
        }
        // A run that reached its limit keeps that ending. The others end here.
        assert_eq!(cancel(&h.store, h.run).await.unwrap(), state, "{case}");
        let stopped = h
            .store
            .inspect_runtime_owned(h.run, &h.config, &office())
            .await
            .unwrap();
        shown.push((case, stopped.follow_up.unwrap().request_link));
        expected.push((case, open));
    }
    // The first review is answered, so nobody has to close it.
    assert_eq!(shown, expected);
}

#[tokio::test]
async fn a_correction_limit_on_the_run_deadline_leaves_only_the_whole_run_duty_after_restart() {
    let mut h = Journey::start().await;
    h.correction_ending_with_the_run().await;
    h.read(0).await;
    h.advance("read-application").await;
    h.reach_the_shared_deadline().await;
    h.restart().await;
    // Expiry is handled before dispatch. No final read is attempted.
    assert!(!h.tick().await);
    h.assert_only_the_whole_run_duty().await;
    h.products.verify().await;
}

#[tokio::test]
async fn an_on_time_correction_read_across_the_shared_deadline_opens_no_second_review() {
    let mut h = Journey::start().await;
    h.correction_ending_with_the_run().await;
    let (url, namespace) = (h.url.clone(), h.namespace.clone());
    // The worker claims the read in time. The deadline passes before the answer.
    h.read_during(1, Some(database_now(&url).await), move || {
        during_request(execute(&url, &namespace, SHARED_DEADLINE));
    })
    .await;
    assert!(h.tick().await);
    h.assert_only_the_whole_run_duty().await;
    h.products.verify().await;
}

/// Newer revisions that prove no submission made after the officer's request.
const UNPROVEN: [&str; 4] = [
    "earlier submission",
    "unlisted status",
    "unreadable time",
    "no time",
];

fn finding(kind: &str) -> &'static str {
    if kind == "earlier submission" {
        "revision-before-request"
    } else {
        "revision-unrecognized"
    }
}

impl Journey {
    /// Serve revision 2 so that it proves no answer to the first request.
    async fn read_unproven(&mut self, kind: &str, first: &Value) {
        let record = "/replies/read-application/1/value/data/domainData";
        let requested: chrono::DateTime<chrono::Utc> =
            first["completedAt"].as_str().unwrap().parse().unwrap();
        let data = self.fixture.pointer_mut(record).unwrap();
        data["status"] = json!("submitted");
        match kind {
            "earlier submission" => {
                let at = requested - chrono::Duration::microseconds(1);
                return self.read_at(1, Some(at)).await;
            }
            "unlisted status" => {
                data["status"] = json!("ARCHIVED");
                return self.read(1).await;
            }
            "unreadable time" => data["submittedAt"] = json!("last Tuesday"),
            _ => drop(data.as_object_mut().unwrap().remove("submittedAt")),
        }
        // Keep the register's own value instead of stamping a readable one.
        self.fields = ["status", "stamped"];
        self.read(1).await;
        self.fields = EXAMPLE;
    }

    /// Status, inspection and the operator list say which newer revision the
    /// register showed, without its values and without stopping the case.
    async fn assert_finding(&self, expected: Option<&str>) {
        let flows = ["revise-application".to_owned()];
        let inspected = self
            .store
            .inspect(self.run, &self.binding)
            .await
            .unwrap()
            .run;
        let status = self.store.status(self.run).await.unwrap();
        let operator = Actor {
            issuer: "https://issuer.example.invalid".into(),
            subject: "officer".into(),
            client_id: "office".into(),
            operator: true,
        };
        let listed = self
            .store
            .list_owned(10, &operator, &flows)
            .await
            .unwrap()
            .remove(0);
        for run in [inspected, status, listed] {
            assert_eq!(run.revision_finding.as_deref(), expected);
            assert_eq!(run.failure_code, None);
        }
    }

    async fn check_now(&self) {
        self.sql("UPDATE {schema}.completion_waits SET not_before=clock_timestamp(); UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp() WHERE state='pending'").await;
    }
}

#[tokio::test]
async fn an_unproven_revision_waits_for_a_newer_submission() {
    for kind in UNPROVEN {
        let mut h = Journey::start().await;
        let (first, _) = h.first_correction().await;
        h.assert_finding(None).await;
        h.read_unproven(kind, &first).await;
        h.advance("read-application").await;
        h.assert_still_waiting_for_a_revision().await;
        h.assert_finding(Some(finding(kind))).await;
        h.restart().await;
        h.check_now().await;
        h.read(2).await;
        h.advance("request-review").await;
        h.assert_finding(None).await;
        h.products.verify().await;
    }
}

#[tokio::test]
async fn an_unproven_revision_reaches_the_office_when_the_correction_period_ends() {
    for kind in UNPROVEN {
        let mut h = Journey::start().await;
        let (first, _) = h.first_correction().await;
        h.read_unproven(kind, &first).await;
        h.advance("read-application").await;
        h.assert_still_waiting_for_a_revision().await;
        h.sql(
            "UPDATE {schema}.completion_waits SET timeout_at=started_at+interval '1 microsecond'",
        )
        .await;
        h.restart().await;
        h.check_now().await;
        h.read_unproven(kind, &first).await;
        h.advance("correction-overdue").await;
        h.advance("correction-overdue").await;
        let ended = h.store.inspect(h.run, &h.binding).await.unwrap();
        assert_eq!(ended.run.outcome.as_deref(), Some("correction-overdue"));
        assert_eq!(ended.follow_up.unwrap().office, "permits", "{kind}");
        assert!(ended.waits.is_empty());
        h.assert_finding(Some(finding(kind))).await;
        let requests = h.products.received_requests().await.unwrap();
        assert_eq!(posts(&requests, "/v1/review-requests"), 1);
        h.products.verify().await;
    }
}

#[tokio::test]
async fn an_unproven_revision_leaves_only_the_whole_run_duty_at_a_shared_deadline() {
    for kind in UNPROVEN {
        let mut h = Journey::start().await;
        h.correction_ending_with_the_run().await;
        let limit = h.store.inspect(h.run, &h.binding).await.unwrap().waits[0].timeout_at;
        let decided = limit - chrono::Duration::days(14);
        h.read_unproven(kind, &json!({"completedAt": decided}))
            .await;
        h.advance("read-application").await;
        h.assert_still_waiting_for_a_revision().await;
        h.reach_the_shared_deadline().await;
        h.restart().await;
        assert!(!h.tick().await);
        h.assert_only_the_whole_run_duty().await;
        let ended = h.store.status(h.run).await.unwrap();
        assert_eq!(ended.revision_finding.as_deref(), Some(finding(kind)));
        h.products.verify().await;
    }
}

#[tokio::test]
async fn a_correction_continues_the_run_that_the_signed_submission_started() {
    let (h, app, submission) = Journey::submitted_by_event().await;
    h.first_correction().await;
    let waiting = h.store.inspect(h.run, &h.binding).await.unwrap();
    let jobs = h.count("jobs").await;
    assert_eq!(
        deliver(&app, &submission).await,
        (StatusCode::NO_CONTENT, Some(h.run))
    );
    // The register does not publish corrections to this trigger. If one is sent
    // here by mistake, its type alone keeps it from starting another run.
    assert_eq!(
        deliver(&app, &event(CORRECTED)).await,
        (StatusCode::UNAUTHORIZED, None)
    );
    assert_eq!((h.count("runs").await, h.count("jobs").await), (1, jobs));
    let still = h.store.inspect(h.run, &h.binding).await.unwrap();
    assert_eq!(still.waits[0].completion, "revision");
    assert_eq!(still.waits[0].timeout_at, waiting.waits[0].timeout_at);
    assert_eq!(still.waits[0].observations, waiting.waits[0].observations);

    h.read(1).await;
    h.advance("request-review").await;
    h.submit(1, false).await;
    assert_eq!(
        deliver(&app, &submission).await,
        (StatusCode::NO_CONTENT, Some(h.run))
    );
    assert_eq!(h.count("runs").await, 1);
    h.products.verify().await;
}

#[tokio::test]
async fn a_submission_during_the_register_read_counts_but_a_future_timestamp_does_not() {
    for (at, expected) in [
        // The mock register stamps the submission only after receiving the GET.
        (None, "request-review"),
        (
            Some(chrono::Utc::now() + chrono::Duration::hours(1)),
            "read-application",
        ),
    ] {
        let h = Journey::start().await;
        h.first_correction().await;
        h.read_at(1, at).await;
        h.advance(expected).await;
        let status = h.store.inspect(h.run, &h.binding).await.unwrap();
        if at.is_some() {
            h.assert_still_waiting_for_a_revision().await;
        } else {
            assert!(status.waits.is_empty());
        }
        h.products.verify().await;
    }
}

#[tokio::test]
async fn a_delayed_final_observation_applies_the_inclusive_submission_limit() {
    for (offset, target) in [(0, "request-review"), (1, "correction-overdue")] {
        let mut h = Journey::start().await;
        h.first_correction().await;
        h.sql("UPDATE {schema}.completion_waits SET timeout_at=clock_timestamp()-interval '1 minute',started_at=clock_timestamp()-interval '14 days 1 minute'").await;
        let cutoff = h.store.inspect(h.run, &h.binding).await.unwrap().waits[0].timeout_at;
        h.restart().await;
        h.read_at(1, Some(cutoff + chrono::Duration::microseconds(offset)))
            .await;
        h.advance(target).await;
        assert!(h
            .store
            .inspect(h.run, &h.binding)
            .await
            .unwrap()
            .waits
            .is_empty());
        h.products.verify().await;
    }
}
