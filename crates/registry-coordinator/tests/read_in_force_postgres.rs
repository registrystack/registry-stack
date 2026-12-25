// SPDX-License-Identifier: Apache-2.0
//! `breg.read-in-force/v1` through the PostgreSQL worker path: two records in
//! force hold the run for a person, and an operator retry after the register
//! is corrected finishes it.
#![cfg(feature = "postgres-test")]

mod support;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_breg_client::BRegProblemCode;
use registry_coordinator::{
    adapters::{ConnectionConfig, HttpAdapters, RuntimeConfig},
    definition::Definition,
    protected_state::StateKeys,
    protocol::AdapterSet,
    reason::{CoordinatorReason, CoordinatorReasonCode},
    store::{Actor, RunInspection, RunStatus, Store, StoreSecurity},
    worker::Worker,
};
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_testing::TestAuthorizationServer;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use support::{config, issuer, TRACE};
use tokio_postgres::NoTls;
use uuid::Uuid;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const WORKFLOW: &str = r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: read-in-force-hold, version: v1}
contracts:
  assignment: {type: breg, source: contract.json}
operations:
  lookup:
    uses: breg.read-in-force/v1
    connection: applications
    record: {contract: assignment}
workflow:
  input: {type: object, additionalProperties: false}
  deadlineSeconds: 3600
  start: call
  steps:
    call:
      type: call
      operation: lookup
      input:
        type: fields
        fields:
          entity: {type: literal, value: assignments}
          subject: {type: literal, value: {district: Colombo}}
          date: {type: literal, value: "2026-06-05"}
      next: found
      onDeclaredRefusal: absent
    found: {type: finish, outcome: found}
    absent: {type: finish, outcome: absent}
  outcomes:
    found: {type: 'null'}
    absent: {type: 'null'}
"#;

fn record_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:breg:record-type:assignment", "type": "object",
        "additionalProperties": false,
        "required": ["district", "officer", "startsOn"],
        "properties": {
            "district": {"type": "string"}, "officer": {"type": "string"},
            "startsOn": {"type": "string", "format": "date"},
            "endsOn": {"type": "string", "format": "date"}
        },
        "x-registry-temporal": {
            "startProperty": "startsOn", "endProperty": "endsOn",
            "valueKind": "date", "semantics": "start-inclusive-end-exclusive",
            "route": "assignments", "nonOverlapScopeProperties": [["district"]]
        }
    })
}

fn row(identifier: &str) -> Value {
    json!({
        "recordId": identifier,
        "revisionId": "1",
        "domainData": {"district": "Colombo", "officer": "synthetic-officer", "startsOn": "2026-01-01"}
    })
}

fn collection(items: Vec<Value>) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("traceparent", TRACE)
        .insert_header(
            "link",
            "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/assignment>; rel=\"describedby\"",
        )
        .set_body_json(json!({
            "items": items,
            "pageInfo": {"nextCursor": null},
            "meta": {
                "registryId": "registry",
                "datasetId": "dataset",
                "recordTypeId": "assignment"
            }
        }))
}

async fn open_store() -> (String, String, Arc<Store>) {
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").expect(
        "COORDINATOR_TEST_DATABASE_URL must name a disposable synthetic PostgreSQL 17+ database",
    );
    let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
    let bootstrap = Store::connect(&url, &namespace).await.expect("connect");
    bootstrap.migrate().await.expect("migrate");
    let store = Arc::new(
        Store::open(
            &url,
            &namespace,
            StoreSecurity {
                database_id: namespace.clone(),
                keys: StateKeys::new(1, BTreeMap::from([(1, [0x11; 32])]), [0x22; 32])
                    .expect("test keys"),
                audit: AuditWriter::from_line_sink(
                    Box::new(std::io::sink()),
                    registry_platform_config::Posture::Production,
                ),
                audit_profile: AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
                    vec![0x33; 32],
                ))
                .expect("audit profile"),
            },
            None,
        )
        .await
        .expect("open store"),
    );
    (url, namespace, store)
}

fn load_workflow(workflow: &str) -> Definition {
    let project = tempfile::tempdir().expect("project");
    std::fs::write(project.path().join("workflow.yaml"), workflow).expect("workflow");
    std::fs::write(
        project.path().join("contract.json"),
        record_schema().to_string(),
    )
    .expect("contract");
    Definition::load(project.path()).expect("valid read-in-force workflow")
}

async fn overlapping_then_corrected(server: &MockServer) {
    // The register first has two overlapping assignments, then is corrected.
    Mock::given(method("GET"))
        .and(path("/v1/records/assignments:as-of"))
        .respond_with(collection(vec![
            row("00000000-0000-4000-8000-0000000000a1"),
            row("00000000-0000-4000-8000-0000000000a2"),
        ]))
        .up_to_n_times(1)
        .with_priority(2)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/records/assignments:as-of"))
        .respond_with(collection(vec![row(
            "00000000-0000-4000-8000-0000000000a1",
        )]))
        .with_priority(3)
        .mount(server)
        .await;
}

#[tokio::test]
async fn two_records_in_force_hold_the_run_until_an_operator_retries() {
    let (url, namespace, store) = open_store().await;
    let definition = load_workflow(WORKFLOW);
    let issuer = issuer().await;
    let server = MockServer::start().await;
    overlapping_then_corrected(&server).await;
    let root = tempfile::tempdir().unwrap();
    let adapters = Arc::new(
        HttpAdapters::new(&config(root.path(), &issuer, &server.uri(), &server.uri())).unwrap(),
    );
    let digest = adapters.binding_digest_for(&definition.workflow);
    let run = store
        .admit(
            &definition,
            json!({}),
            "synthetic-producer",
            &Uuid::new_v4().to_string(),
            &digest,
        )
        .await
        .expect("admit");
    let worker = Worker::new(store.clone(), adapters.clone());

    assert!(worker.tick().await.expect("ambiguous read"));
    // Drain anything else due; a hold must not advance or finish the run.
    while worker.tick().await.expect("tick") {}
    let held = store.status(run).await.expect("held status");
    assert_eq!(held.state, "attention", "{held:?}");
    assert_eq!(held.failure_code.as_deref(), Some("in-force-ambiguous"));
    assert_eq!(held.outcome, None);
    assert_eq!(held.step, "call");
    assert!(!held.uncertain);

    let (client, connection) = tokio_postgres::connect(&url, NoTls).await.expect("client");
    tokio::spawn(async move { connection.await.expect("connection") });
    let job: String = client
        .query_one(
            &format!("SELECT state FROM {namespace}.jobs WHERE run_id=$1 AND step='call'"),
            &[&run],
        )
        .await
        .expect("job row")
        .get(0);
    println!("held job state: {job}");

    let inspection = store.inspect(run, &digest).await.expect("inspect");
    println!(
        "recovery: {}",
        serde_json::to_string(&inspection.recovery).unwrap()
    );
    // Inspection names the two records and the date, so the operator can
    // correct the register without tracing the run's input elsewhere.
    let step = inspection
        .steps
        .iter()
        .find(|step| step.step == "call")
        .expect("the held step");
    assert_eq!(
        serde_json::to_value(step).unwrap()["holdDetail"],
        json!({
            "date": "2026-06-05",
            "recordIds": [
                "00000000-0000-4000-8000-0000000000a1",
                "00000000-0000-4000-8000-0000000000a2"
            ]
        })
    );
    // At rest the detail is sealed like other product-derived state.
    let stored: Option<String> = client
        .query_one(
            &format!(
                "SELECT hold_detail::text FROM {namespace}.jobs WHERE run_id=$1 AND step='call'"
            ),
            &[&run],
        )
        .await
        .expect("hold detail column")
        .get(0);
    let stored = stored.expect("the hold detail is stored");
    assert!(
        !stored.contains("0000000000a1") && !stored.contains("2026-06-05"),
        "the hold detail is sealed at rest"
    );
    assert!(
        inspection.recovery.retry_allowed,
        "an operator can retry a held read"
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "the hold does not retry on its own"
    );

    store
        .retry_same(run, &digest)
        .await
        .expect("operator retry");
    while worker.tick().await.expect("tick after retry") {}
    let done = store.status(run).await.expect("finished status");
    assert_eq!(done.state, "finished", "{done:?}");
    assert_eq!(done.outcome.as_deref(), Some("found"));
    let cleared: Option<Value> = client
        .query_one(
            &format!("SELECT hold_detail FROM {namespace}.jobs WHERE run_id=$1 AND step='call'"),
            &[&run],
        )
        .await
        .expect("hold detail column")
        .get(0);
    assert_eq!(cleared, None, "a read that answered clears the hold detail");
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    issuer.stop().await;
}

/// The register adds an optional field after the contract of the workflow was
/// generated. A later step never sees it, and a value in it stops the run.
#[tokio::test]
async fn a_field_added_to_the_register_is_hidden_while_empty_and_refused_once_filled() {
    let workflow = WORKFLOW
        .replace(
            "operations:\n",
            "transforms:
  route:
    runtime: rhai
    source: functions.rhai
    entrypoint: route
    inputs: {record: {operationOutput: lookup}}
    output: {type: string, enum: [hidden, seen]}
operations:\n",
        )
        .replace("next: found", "next: look")
        .replace(
            "    found: {type: finish, outcome: found}",
            "    look:
      type: choose
      choose: {type: transform, transform: route, inputs: {record: {type: step, step: call}}}
      cases: {hidden: found, seen: absent}
    found: {type: finish, outcome: found}",
        );
    let project = tempfile::tempdir().expect("project");
    for (name, content) in [
        ("workflow.yaml", workflow),
        ("contract.json", record_schema().to_string()),
        (
            "functions.rhai",
            r#"fn route(args) { if "remark" in args.record.domainData { "seen" } else { "hidden" } }"#
                .to_owned(),
        ),
    ] {
        std::fs::write(project.path().join(name), content).expect("project file");
    }
    let definition = Definition::load(project.path()).expect("valid workflow");
    let (_, _, store) = open_store().await;
    let issuer = issuer().await;
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let adapters = Arc::new(
        HttpAdapters::new(&config(root.path(), &issuer, &server.uri(), &server.uri())).unwrap(),
    );
    let digest = adapters.binding_digest_for(&definition.workflow);
    let worker = Worker::new(store.clone(), adapters);
    for (remark, state, outcome, code) in [
        (Value::Null, "finished", Some("found"), None),
        (json!("filled"), "failed", None, Some("invalid-response")),
    ] {
        let mut record = row("00000000-0000-4000-8000-0000000000a1");
        record["domainData"]["remark"] = remark;
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/v1/records/assignments:as-of"))
            .respond_with(collection(vec![record]))
            .mount(&server)
            .await;
        let key = Uuid::new_v4().to_string();
        let run = store
            .admit(&definition, json!({}), "synthetic-producer", &key, &digest)
            .await
            .expect("admit");
        while worker.tick().await.expect("tick") {}
        let status = store.status(run).await.expect("status");
        assert_eq!(status.state, state, "{status:?}");
        assert_eq!(status.outcome.as_deref(), outcome);
        assert_eq!(status.failure_code.as_deref(), code);
    }
    issuer.stop().await;
}

async fn refused_party_read(project: Value) -> RunStatus {
    let definition = load_workflow(&project.to_string());
    let (_, _, store) = open_store().await;
    let root = tempfile::tempdir().unwrap();
    let read = party_read(root.path()).await;
    let code = BRegProblemCode::ActingForNotHeld;
    let problem = ResponseTemplate::new(code.status())
        .insert_header("traceparent", TRACE)
        .insert_header("cache-control", "no-store")
        .set_body_raw(
            json!({
                "type": format!("https://id.registrystack.org/problems/registry-breg/{}", code.code().replace('.', "/")),
                "title": "Refused", "status": code.status(), "code": code.code(),
                "detail": code.detail(), "traceId": TRACE.split('-').nth(1).unwrap()
            }).to_string(),
            "application/problem+json",
        );
    Mock::given(method("GET"))
        .and(path("/v1/records/assignments:as-of"))
        .respond_with(problem)
        .with_priority(2)
        .mount(&read.server)
        .await;

    let (worker, pending) = retry_party_read(&read, &store, &definition).await;
    while worker.tick().await.expect("finish refusal route") {}
    let run = pending.run.run_id;
    let done = store
        .inspect(run, &pending.run.binding_digest)
        .await
        .unwrap();
    assert_requests(&read, run, &[1, 2], 2).await;
    assert!(!done.run.uncertain);
    let inspection = serde_json::to_string(&done).unwrap();
    for private in [
        read.starter.issuer.as_str(),
        read.starter.subject.as_str(),
        read.starter.client_id.as_str(),
        read.company.as_str(),
        code.code(),
        code.detail(),
    ] {
        assert!(
            !inspection.contains(private),
            "inspection disclosed private data"
        );
    }
    read.issuer.stop().await;
    done.run
}

#[tokio::test]
async fn revocation_between_attempts_routes_mandate_not_held() {
    let mut project = party_project();
    let flow = &mut project["workflow"];
    flow["steps"]["check-company"]["onDeclaredRefusal"] = json!("refused");
    // Return the entire step output so an extra member cannot go unnoticed.
    flow["steps"]["refused"] = json!({
        "type": "finish", "outcome": "refused",
        "output": {"type": "step", "step": "check-company"}
    });
    flow["outcomes"]["refused"] = json!({"type": "object"});

    let done = refused_party_read(project).await;
    assert_eq!(done.state, "finished");
    assert_eq!(done.step, "refused");
    assert_eq!(done.outcome.as_deref(), Some("refused"));
    assert!(done.failure_code.is_none());
    assert!(done.output == Some(json!({"refusalCode": "mandate-not-held"})));
}

fn party_project() -> Value {
    let mut project = registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(WORKFLOW.as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    project["operations"]["party-lookup"] = project["operations"]["lookup"].clone();
    project["operations"]["party-lookup"]["connection"] = json!("party-register");
    let flow = &mut project["workflow"];
    flow["actingFor"] = json!({"type": "starter", "party": {"input": "/company"}});
    flow["input"]["properties"] = json!({"company": {"type": "string", "format": "uuid"}});
    flow["input"]["required"] = json!(["company"]);
    flow["start"] = json!("check-company");
    let steps = &mut flow["steps"];
    steps["check-company"] = steps["call"].clone();
    steps["check-company"]["operation"] = json!("party-lookup");
    steps["check-company"]["as"] = json!("party");
    steps["check-company"]["next"] = json!("call");
    project
}

struct PartyRead {
    issuer: TestAuthorizationServer,
    server: MockServer,
    runtime: RuntimeConfig,
    starter: Actor,
    company: String,
}

async fn party_read(root: &std::path::Path) -> PartyRead {
    let issuer = issuer().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/records/assignments:as-of"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    let mut runtime = config(root, &issuer, &server.uri(), &server.uri());
    let ConnectionConfig::Breg(mut party) = runtime.connections["applications"].clone() else {
        panic!("expected the BReg service connection");
    };
    party.profile = "party-reader".into();
    runtime
        .connections
        .insert("party-register".into(), ConnectionConfig::Breg(party));
    let starter = Actor {
        issuer: "urn:example:starter-issuer".into(),
        subject: "verified-starter".into(),
        client_id: "starter-client".into(),
        operator: false,
    };
    PartyRead {
        issuer,
        server,
        runtime,
        starter,
        company: Uuid::new_v4().to_string(),
    }
}

async fn retry_party_read(
    read: &PartyRead,
    store: &Arc<Store>,
    definition: &Definition,
) -> (Worker, RunInspection) {
    let adapters = Arc::new(HttpAdapters::new(&read.runtime).unwrap());
    let digest = adapters.binding_digest_for(&definition.workflow);
    let run = store
        .admit_owned(
            definition,
            json!({"company": read.company}),
            &read.starter,
            "company-check",
            &digest,
        )
        .await
        .expect("admit starter party read");
    let worker = Worker::new(store.clone(), adapters);
    assert!(worker.tick().await.expect("temporary outage"));
    let pending = store.inspect(run, &digest).await.unwrap();
    assert_eq!(
        pending.run.failure_code.as_deref(),
        Some("transport-unavailable")
    );
    assert!(!pending.run.uncertain);
    let due = pending.run.next_due_at.expect("automatic retry scheduled");
    tokio::time::sleep((due - chrono::Utc::now()).to_std().unwrap_or_default()).await;
    assert!(worker.tick().await.expect("automatic retry"));
    (worker, pending)
}

#[tokio::test]
async fn statement_and_run_headers_are_sent_on_every_attempt_and_on_recovery() {
    let definition = load_workflow(&party_project().to_string());
    let (url, namespace, store) = open_store().await;
    let root = tempfile::tempdir().unwrap();
    let read = party_read(root.path()).await;
    overlapping_then_corrected(&read.server).await;
    let (worker, pending) = retry_party_read(&read, &store, &definition).await;
    let run = pending.run.run_id;
    let digest = pending.run.binding_digest.clone();
    let held = store.inspect(run, &digest).await.unwrap();
    assert_eq!(held.run.state, "attention");
    assert_eq!(held.run.failure_code.as_deref(), Some("in-force-ambiguous"));
    drop(worker);
    drop(store);

    // Reopen with no in-memory starter context. Replay starts a fresh lease sequence.
    let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
    let operator = Actor {
        issuer: "urn:example:operator-issuer".into(),
        subject: "retry-operator".into(),
        client_id: "operator-client".into(),
        operator: true,
    };
    let reason = CoordinatorReason {
        reason_code: CoordinatorReasonCode::ReceiverRecovered,
        operator_reference: None,
    };
    store
        .retry_same_owned(run, &digest, &operator, &reason)
        .await
        .expect("operator retry");
    let worker = Worker::new(
        store.clone(),
        Arc::new(HttpAdapters::new(&read.runtime).unwrap()),
    );
    while worker.tick().await.expect("tick after recovery") {}
    let done = store.inspect(run, &digest).await.unwrap();
    assert_eq!(done.run.outcome.as_deref(), Some("found"));

    // Match each party request to the lease recorded before the next retry.
    let attempts = [pending, held, done].map(|inspection| {
        inspection
            .steps
            .iter()
            .find(|step| step.step == "check-company")
            .expect("party read")
            .attempt
    });
    assert_eq!(attempts, [1, 2, 1]);
    assert_requests(&read, run, &attempts, 4).await;
    read.issuer.stop().await;
}

async fn assert_requests(read: &PartyRead, run: Uuid, attempts: &[i16], total: usize) {
    let requests = read.server.received_requests().await.unwrap();
    assert_eq!(requests.len(), total);
    let run_id = run.to_string();
    for (index, request) in requests.iter().enumerate() {
        let attempt = attempts.get(index);
        let headers = &request.headers;
        assert!(!headers.contains_key("txn-token"));
        assert!(headers
            .values()
            .all(|value| !value.to_str().unwrap().contains(&read.starter.issuer)));
        assert_eq!(headers.get_all("authorization").iter().count(), 1);
        let bearer = headers["authorization"]
            .to_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        let Ok(payload) = URL_SAFE_NO_PAD.decode(bearer.split('.').nth(1).unwrap()) else {
            panic!("invalid service token encoding");
        };
        let claims: Value = serde_json::from_slice(&payload).unwrap();
        assert!(claims["iss"] == read.issuer.issuer());
        assert!(
            claims["sub"] == "coordinator-reader",
            "wrong service subject"
        );
        assert!(
            claims["client_id"] == "application-reader",
            "wrong service client"
        );

        let profile = if attempt.is_some() {
            "party-reader"
        } else {
            "follow-up-reader"
        };
        assert!(request
            .url
            .query_pairs()
            .any(|(key, value)| key == "accessProfile" && value == profile));
        let statement_count = headers
            .iter()
            .filter(|(name, _)| name.as_str().starts_with("registry-"))
            .count();
        if let Some(attempt) = attempt {
            let attempt = attempt.to_string();
            let expected = [
                ("registry-acting-for", read.company.as_str()),
                ("registry-acting-for-actor", read.starter.subject.as_str()),
                ("registry-run-id", run_id.as_str()),
                ("registry-run-step", "check-company"),
                ("registry-run-attempt", attempt.as_str()),
            ];
            assert_eq!(statement_count, expected.len());
            for (name, value) in expected {
                assert!(
                    headers
                        .get_all(name)
                        .iter()
                        .map(|header| header.as_bytes())
                        .eq([value.as_bytes()]),
                    "expected exactly one matching {name} on attempt {attempt}"
                );
            }
        } else {
            assert_eq!(
                statement_count, 0,
                "the default service read carries no statement"
            );
        }
    }
}
