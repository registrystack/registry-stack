// SPDX-License-Identifier: Apache-2.0
//! A native BReg Proposal transition delivered to native authenticated ingress.
#![cfg(feature = "postgres-test")]
#[path = "support/breg_service.rs"]
mod breg_service;
mod support;

use axum::{
    body::Bytes, extract::State, http::HeaderMap, response::IntoResponse, routing::post, Router,
};
use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
    BRegPatchRequest, BRegProblemCode, BRegProposalState, BRegRecordFormat, BRegRecordOptions,
};
use registry_coordinator::{deployment, runtime::RuntimeConfig};
use registry_platform_crypto::delivery_signature::{sign, DeliveryKey, DeliveryKeys};
use serde_json::{json, Value};
use std::{
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const TARGET: &str = "/v1/events/proposal-event-proof/submitted";
const START: &str = "/v1/events/application-start-proof/submitted";
const OTHER_TARGET: &str = "/v1/events/proposal-event-proof/other-submitted";
const KEY: &[u8] = &[0x5a; 32];
type Delivery = (HeaderMap, Vec<u8>, u16);
#[derive(Clone, Default)]
struct Relay {
    destination: Arc<Mutex<Option<String>>>,
    deliveries: Arc<Mutex<Vec<Delivery>>>,
    wrong_trigger: Arc<Mutex<Option<(u16, Value)>>>,
}
async fn forward(
    State(relay): State<Relay>,
    mut headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    headers.remove("host");
    let origin = relay
        .destination
        .lock()
        .unwrap()
        .clone()
        .expect("ingress started before Submit");
    let client = registry_platform_httputil::reqwest_client();
    let refused = client
        .post(format!("{origin}{OTHER_TARGET}"))
        .headers(headers.clone())
        .body(body.clone())
        .send()
        .await
        .unwrap();
    let status = refused.status().as_u16();
    let problem = refused.json().await.unwrap_or(Value::Null);
    *relay.wrong_trigger.lock().unwrap() = Some((status, problem));
    let response = client
        .post(format!("{origin}{TARGET}"))
        .headers(headers.clone())
        .body(body.clone())
        .send()
        .await
        .unwrap();
    let status = response.status();
    let answer = response.bytes().await.unwrap();
    relay
        .deliveries
        .lock()
        .unwrap()
        .push((headers, body.to_vec(), status.as_u16()));
    (status, [("content-type", "application/json")], answer)
}
/// Pass BReg's request on unchanged, but lose Coordinator's first answer.
async fn lose_first_answer(
    State(relay): State<Relay>,
    mut headers: HeaderMap,
    body: Bytes,
) -> axum::http::StatusCode {
    headers.remove("host");
    let origin = relay.destination.lock().unwrap().clone().unwrap();
    let response = registry_platform_httputil::reqwest_client()
        .post(format!("{origin}{START}"))
        .headers(headers.clone())
        .body(body.clone())
        .send()
        .await
        .unwrap();
    let status = response.status();
    let mut deliveries = relay.deliveries.lock().unwrap();
    deliveries.push((headers, body.to_vec(), status.as_u16()));
    if deliveries.len() == 1 {
        return axum::http::StatusCode::BAD_GATEWAY;
    }
    status
}
struct OwnedCoordinator {
    database: String,
    namespace: String,
    role: String,
}
impl Drop for OwnedCoordinator {
    fn drop(&mut self) {
        let database = self.database.clone();
        let namespace = self.namespace.clone();
        let role = self.role.clone();
        let result = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let (admin, connection) =
                        tokio_postgres::connect(&database, tokio_postgres::NoTls).await?;
                    let task = tokio::spawn(connection);
                    admin
                        .batch_execute(&format!(
                            "DROP SCHEMA IF EXISTS {namespace} CASCADE; DROP ROLE IF EXISTS {role}"
                        ))
                        .await?;
                    task.abort();
                    Ok::<(), tokio_postgres::Error>(())
                })
        })
        .join();
        if !matches!(result, Ok(Ok(()))) {
            eprintln!("fixture-owned Coordinator cleanup failed");
        }
    }
}
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
async fn start(config: &Path, origin: &str) -> Process {
    let log_path = config.with_extension("log");
    support::private_file(&log_path, b"");
    let log = std::fs::OpenOptions::new()
        .append(true)
        .open(&log_path)
        .unwrap();
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_coordinator"))
            .arg("--runtime-config")
            .arg(config)
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "native Coordinator exited; inspect {}",
            log_path.display()
        );
        if registry_platform_httputil::reqwest_client()
            .get(format!("{origin}/ready"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            return process;
        }
        assert!(
            Instant::now() < deadline,
            "Coordinator not ready; inspect {}",
            log_path.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
/// The native Coordinator serving one packaged workflow. It stops before its
/// database objects are removed.
struct Coordinator {
    _process: Process,
    _owned: OwnedCoordinator,
    root: std::path::PathBuf,
    origin: String,
}
impl Coordinator {
    async fn serve(
        issuer: &registry_platform_testing::TestAuthorizationServer,
        breg: &breg_service::Breg,
        workflow: &Value,
        triggers: &[(&str, u8)],
    ) -> Self {
        Self::serve_project(issuer, breg, workflow, None, triggers).await
    }

    async fn serve_project(
        issuer: &registry_platform_testing::TestAuthorizationServer,
        breg: &breg_service::Breg,
        workflow: &Value,
        diagram: Option<&str>,
        triggers: &[(&str, u8)],
    ) -> Self {
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .unwrap()
            .keep();
        let project = root.join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(
            project.join("workflow.yaml"),
            serde_norway::to_string(workflow).unwrap(),
        )
        .unwrap();
        if let Some(diagram) = diagram {
            std::fs::write(project.join("procedure.bpmn"), diagram).unwrap();
        }
        let package = root.join("package");
        let digest = deployment::package(&project, &package).unwrap();
        let database = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("owned disposable Coordinator PostgreSQL");
        let (admin, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
            .await
            .unwrap();
        let admin_task = tokio::spawn(connection);
        let role = format!("coord_event_{}", uuid::Uuid::new_v4().simple());
        let password = uuid::Uuid::new_v4().simple().to_string();
        admin.batch_execute(&format!("CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS")).await.unwrap();
        let mut runtime_url = url::Url::parse(&database).unwrap();
        runtime_url.set_username(&role).unwrap();
        runtime_url.set_password(Some(&password)).unwrap();
        support::private_file(&root.join("runtime-url"), runtime_url.as_str().as_bytes());
        support::private_file(&root.join("migration-url"), database.as_bytes());
        for (name, byte) in [("state-key", 71), ("admission-key", 72), ("audit-key", 73)] {
            support::private_file(&root.join(name), &[byte; 32]);
        }
        let id = workflow["project"]["id"].as_str().unwrap();
        let mut keys = json!({});
        for (trigger, byte) in triggers {
            support::private_file(&root.join(format!("{trigger}-key")), &[*byte; 32]);
            keys[trigger] = json!({"hmacSha256KeyRef":format!("secret:file/{trigger}-key")});
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let origin = format!("http://{address}");
        let mut runtime = support::config(&root, issuer, &breg.base_url, "http://127.0.0.1:1")
            .document()
            .unwrap();
        runtime["connections"]
            .as_object_mut()
            .unwrap()
            .remove("notices");
        runtime["connections"]["applications"]["profile"] = json!("reader");
        runtime["database"] = json!({"runtimeUrlRef":"secret:file/runtime-url","migrationUrlRef":"secret:file/migration-url","transport":"loopback-plaintext"});
        runtime["eventSources"] = json!({"registry":{"source":"urn:registrystack:registry:coordinator-action-proof:instance:coordinator-action-proof","triggers":{id:keys}}});
        runtime["deployment"] = json!({"databaseId":"native-event-proof","runtimeRole":role,
        "operatorProfiles":[],"recoveryProfiles":[],
        "workflows":{id:{"package":{"root":package,"expectedDigest":digest},"startingProfiles":[],"operatorProfiles":["application-reader"],"recoveryProfiles":[]}},
        "listener":{"bind":address.to_string(),"tlsTermination":"loopback-plaintext"},
        "authentication":{"issuers":{"main":{"issuer":issuer.issuer(),"audience":"urn:coordinator:native-event","scopeClaim":"scope","jwksSource":{"type":"uri","uri":issuer.jwks_uri()},"allowedClients":"from-access-profiles"}},
            "accessProfiles":{"application-reader":{"actsAs":"operator","requesterClients":["application-reader"],"subjects":["coordinator-reader"],"requiredScopes":["coordinator:operate"]}}},
        "auditFile":root.join("audit/events.jsonl"),"auditKeyRef":"secret:file/audit-key","activeStateKey":1,"stateKeys":{"1":{"keyRef":"secret:file/state-key"}},"admissionKeyRef":"secret:file/admission-key"});
        let owned = OwnedCoordinator {
            database: database.clone(),
            namespace: runtime["namespace"].as_str().unwrap().to_owned(),
            role: role.clone(),
        };
        let config = root.join("runtime.yaml");
        std::fs::write(&config, serde_norway::to_string(&runtime).unwrap()).unwrap();
        let runtime = RuntimeConfig::load(&config).unwrap();
        let workflows = deployment::load_workflows(deployment::config(&runtime).unwrap()).unwrap();
        let migration = deployment::open_ctl(&runtime, true).await.unwrap();
        deployment::apply(&migration, &runtime, &workflows, &[], None)
            .await
            .unwrap();
        drop(migration);
        admin_task.abort();
        let process = start(&config, &origin).await;
        Self {
            _process: process,
            _owned: owned,
            root,
            origin,
        }
    }

    fn finish(self) {
        let root = self.root.clone();
        drop(self);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Read run state through the public API, as an operator does.
    async fn read(
        &self,
        issuer: &registry_platform_testing::TestAuthorizationServer,
        path: &str,
    ) -> Value {
        let operator = issuer.issue_access_token(
            "application-reader",
            "coordinator-reader",
            "urn:coordinator:native-event",
            "coordinator:operate",
            chrono::Utc::now().timestamp() + 300,
        );
        let response = registry_platform_httputil::reqwest_client()
            .get(format!("{}{path}", self.origin))
            .bearer_auth(&operator)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        response.json().await.unwrap()
    }
}
fn refresh_signature(headers: &mut HeaderMap, body: &[u8]) {
    headers.remove("content-length");
    let id = headers["webhook-id"].to_str().unwrap();
    let timestamp = chrono::Utc::now().timestamp().try_into().unwrap();
    let keys = DeliveryKeys::new(DeliveryKey::new(KEY).unwrap(), None).unwrap();
    let signature = sign(&keys, id, timestamp, body).unwrap();
    headers.insert("webhook-timestamp", timestamp.to_string().parse().unwrap());
    headers.insert("webhook-signature", signature.parse().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native BReg prerequisites; run products/coordinator/scripts/test-breg-action.py"]
async fn native_proposal_event_admits_one_run_without_conferring_apply_authority() {
    let issuer = support::issuer().await;
    let relay = Relay::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_origin = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(TARGET, post(forward))
        .with_state(relay.clone());
    let relay_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let breg = breg_service::Breg::start_events(&issuer, &relay_origin).await;
    let schema: Value = serde_json::from_str(include_str!(
        "../../../products/breg/generated/event-schemas/proposal-lifecycle.schema.json"
    ))
    .unwrap();
    // Coordinator schema positions are local projections. Reuse the exact
    // producer property schemas needed by this mapping, without importing its
    // resource-level $id or altering the native envelope delivered below.
    let projection = json!({"type":"object","required":["proposalId","revision","transition"],
        "properties":{"proposalId":schema["properties"]["proposalId"],
            "revision":schema["properties"]["revision"],"transition":schema["properties"]["transition"]}});
    let mut workflow = json!({"apiVersion":"id.registrystack.org/formats/coordinator/project/v1","kind":"CoordinatorProject",
        "project":{"id":"proposal-event-proof","version":"1"},
        "workflow":{"input":{"type":"object","additionalProperties":false,"required":["proposalId"],"properties":{"proposalId":{"type":"string","format":"uuid"}}},
            "eventTriggers":{"submitted":{"source":"registry","eventType":"proposal.submitted","dataSchema":"https://id.registrystack.org/contracts/breg/proposal-event/v1",
                "event":{"type":"object","required":["data"],"properties":{"data":projection}},
                "input":{"type":"fields","fields":{"proposalId":{"type":"input","path":"/data/proposalId"}}}}},
            "deadlineSeconds":300,"start":"observed","steps":{"observed":{"type":"finish","outcome":"observed","output":{"type":"input"}}},
            "outcomes":{"observed":{"type":"object","additionalProperties":false,"required":["proposalId"],"properties":{"proposalId":{"type":"string","format":"uuid"}}}}}});
    workflow["workflow"]["eventTriggers"]["other-submitted"] =
        workflow["workflow"]["eventTriggers"]["submitted"].clone();
    let native = Coordinator::serve(
        &issuer,
        &breg,
        &workflow,
        &[("submitted", 0x5a), ("other-submitted", 0x5b)],
    )
    .await;
    let origin = native.origin.clone();
    let config = native.root.join("runtime.yaml");
    *relay.destination.lock().unwrap() = Some(origin.clone());
    let client = breg.client(&issuer);
    let metadata = client.registry_contract(Some("writer")).await.unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.item.create", "writer")
        .unwrap()
    else {
        panic!("native Create grant")
    };
    let record = client
        .create_record(
            &create,
            &BRegCreateRequest::new(
                json!({"owner":"coordinator-reader","label":"Before"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .unwrap(),
            &BRegIdempotencyKey::parse("native-event-seed").unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap()
        .value
        .data
        .record_id;
    let action = metadata
        .value
        .select_action("manual-item", "writer")
        .unwrap();
    // The applicant starts and submits the Proposal in BReg; Coordinator
    // only follows the resulting product event.
    let invocation = BRegActionInvocationRequest::new(
        &action,
        json!({"targetId":record,"label":"After"})
            .as_object()
            .unwrap()
            .clone(),
        None,
    )
    .unwrap();
    let draft = client
        .start_proposal(
            &action,
            &invocation,
            &BRegIdempotencyKey::parse("native-event-start").unwrap(),
        )
        .await
        .unwrap()
        .value;
    let prepared = client
        .prepare_proposal(
            &draft,
            "submit",
            json!({}),
            &BRegIdempotencyKey::parse("native-event-submit").unwrap(),
        )
        .unwrap();
    let submission = client.execute_proposal(&prepared).await.unwrap().value;
    let submitted = serde_json::to_value(&submission).unwrap();
    let proposal = submitted["id"].as_str().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if !relay.deliveries.lock().unwrap().is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "real BReg outbox delivery did not arrive"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (headers, body, status) = relay.deliveries.lock().unwrap()[0].clone();
    let (wrong_status, problem) = relay.wrong_trigger.lock().unwrap().take().unwrap();
    assert_eq!(wrong_status, 401);
    assert_eq!(problem["code"], "event.unauthenticated");
    let log = std::fs::read_to_string(config.with_extension("log")).unwrap();
    assert!(log
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .any(|entry| {
            entry["fields"]["trace_id"] == problem["traceId"]
                && entry["fields"]["failed_check"] == "delivery-signature"
        }));
    assert_eq!(status, 204, "native producer signature passes real ingress");
    let event: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(event["data"]["proposalId"], proposal);
    assert_eq!(event["data"]["transition"], "submitted");
    assert!(
        !String::from_utf8_lossy(&body).contains("After"),
        "event contains no editable input values"
    );
    // The native service owns the sole audit writer. Observe its persisted
    // state through its authenticated public API, as an operator does.
    let http = registry_platform_httputil::reqwest_client();
    let operator = issuer.issue_access_token(
        "application-reader",
        "coordinator-reader",
        "urn:coordinator:native-event",
        "coordinator:operate",
        chrono::Utc::now().timestamp() + 300,
    );
    let response = http
        .get(format!("{origin}/v1/runs?limit=100"))
        .bearer_auth(&operator)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let runs: Value = response.json().await.unwrap();
    assert_eq!(runs["runs"].as_array().unwrap().len(), 1);
    let run = runs["runs"][0]["runId"].as_str().unwrap().to_owned();
    for _ in 0..2 {
        let response = http
            .post(format!("{origin}{TARGET}"))
            .headers(headers.clone())
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 204, "exact native event redelivery");
    }
    let mut changed = event.clone();
    changed["data"]["revision"] = json!(event["data"]["revision"].as_u64().unwrap() + 1);
    let changed = registry_platform_canonical_json::canonicalize_json(&changed).unwrap();
    let mut authenticated = headers.clone();
    refresh_signature(&mut authenticated, &changed);
    assert_eq!(
        http.post(format!("{origin}{TARGET}"))
            .headers(authenticated)
            .body(changed)
            .send()
            .await
            .unwrap()
            .status(),
        409,
        "authenticated changed event identity conflicts"
    );
    let mut unauthenticated = headers.clone();
    unauthenticated.remove("webhook-signature");
    assert_eq!(
        http.post(format!("{origin}{TARGET}"))
            .headers(unauthenticated)
            .body(body)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let response = http
        .get(format!("{origin}/v1/runs?limit=100"))
        .bearer_auth(&operator)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let runs: Value = response.json().await.unwrap();
    assert_eq!(runs["runs"].as_array().unwrap().len(), 1);
    assert_eq!(runs["runs"][0]["runId"], run);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let response = http
            .get(format!("{origin}/v1/runs/{run}"))
            .bearer_auth(&operator)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let state: Value = response.json().await.unwrap();
        if state["state"] == "finished" {
            assert_eq!(state["output"], json!({"proposalId":proposal}));
            break;
        }
        assert!(Instant::now() < deadline, "native event Run did not finish");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // The producer's event authentication and its Run do not confer BReg Apply.
    let bearer = issuer.issue_access_token(
        "application-reader",
        "coordinator-reader",
        "urn:example:applications",
        "applications:read",
        chrono::Utc::now().timestamp() + 300,
    );
    let refused = http.post(format!("{}/v1/proposals/{proposal}/apply?accessProfile=reader", breg.base_url))
        .bearer_auth(bearer).header("idempotency-key", "event-direct-apply-refusal")
        .header("if-match", submitted["links"]["apply"]["ifMatch"].as_str().unwrap())
        .json(&json!({"submissionVersion":submitted["submissionVersion"],"effectDigest":submitted["effectDigest"]}))
        .send().await.unwrap();
    assert_eq!(
        refused.status(),
        403,
        "BReg refuses the reader profile before looking up the Proposal"
    );
    let problem: Value = refused.json().await.unwrap();
    assert_eq!(
        problem["code"],
        BRegProblemCode::ProfileNotAuthorized.code()
    );

    let current = client.read_proposal(&submission).await.unwrap().value;
    assert_eq!(current.state(), BRegProposalState::Submitted);
    assert_eq!(current.revision(), submission.revision());
    assert_eq!(
        current.submission_version(),
        submission.submission_version()
    );
    assert_eq!(current.effect_digest(), submission.effect_digest());
    assert!(current.application().is_none());
    let unchanged = client
        .get_record(
            "items",
            &record,
            &BRegRecordOptions::default()
                .access_profile("writer")
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unchanged.value.data.domain_data["label"], "Before");
    assert_eq!(unchanged.value.data.revision_id, "1");
    drop(client);
    breg.finish();
    relay_task.abort();
    native.finish();
    issuer.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native BReg prerequisites; run products/coordinator/scripts/test-breg-action.py"]
async fn native_first_submission_starts_one_run_and_a_correction_starts_none() {
    let issuer = support::issuer().await;
    let relay = Relay::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_origin = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(START, post(lose_first_answer))
        .with_state(relay.clone());
    let relay_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let breg = breg_service::Breg::start_events(&issuer, &relay_origin).await;
    let sample = breg.hook_sample("application-submitted");
    let input = json!({"type":"object","additionalProperties":false,"required":["applicationId"],
        "properties":{"applicationId":{"type":"string","format":"uuid"}}});
    let workflow = json!({"apiVersion":"id.registrystack.org/formats/coordinator/project/v1","kind":"CoordinatorProject",
        "project":{"id":"application-start-proof","version":"1"},
        "operations":{"read":{"uses":"breg.read-record/v1","connection":"applications"}},
        "workflow":{"input":input,
            "eventTriggers":{"submitted":{"source":"registry","eventType":"application-submitted","dataSchema":sample["dataschema"],
                "event":{"type":"object","required":["data"],"properties":{"data":{"type":"object","required":["recordId"],
                    "properties":{"recordId":{"type":"string","format":"uuid"}}}}},
                "input":{"type":"fields","fields":{"applicationId":{"type":"input","path":"/data/recordId"}}}}},
            "deadlineSeconds":300,"procedure":"procedure.bpmn","processId":"application-start",
            "bindings":{
                "read-application":{"type":"call","operation":"read","input":{"type":"fields","fields":{
                    "collection":{"type":"literal","value":"applications"},"recordId":{"type":"input","path":"/applicationId"}}}},
                "observed":{"type":"finish","outcome":"observed","output":{"type":"fields","fields":{
                    "applicationId":{"type":"step","step":"read-application","path":"/data/recordId"},
                    "revision":{"type":"step","step":"read-application","path":"/data/revisionId"},
                    "status":{"type":"step","step":"read-application","path":"/data/domainData/status"}}}}},
            "outcomes":{"observed":{"type":"object","additionalProperties":false,"required":["applicationId","revision","status"],
                "properties":{"applicationId":{"type":"string","format":"uuid"},"revision":{"type":"string"},"status":{"type":"string"}}}}}});
    let diagram = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="https://example.org/application-start">
  <process id="application-start" isExecutable="true">
    <startEvent id="start"/>
    <serviceTask id="read-application" name="Read the application"/>
    <endEvent id="observed" name="Application read"/>
    <sequenceFlow id="to-read" sourceRef="start" targetRef="read-application"/>
    <sequenceFlow id="to-observed" sourceRef="read-application" targetRef="observed"/>
  </process>
</definitions>"#;
    let native = Coordinator::serve_project(
        &issuer,
        &breg,
        &workflow,
        Some(diagram),
        &[("submitted", 0x5c)],
    )
    .await;
    *relay.destination.lock().unwrap() = Some(native.origin.clone());

    let client = breg.client(&issuer);
    let metadata = client.registry_contract(Some("writer")).await.unwrap();
    let grant = |operation| {
        metadata
            .value
            .select_direct_write(operation, "writer")
            .unwrap()
    };
    let (BRegDirectWrite::Create(create), BRegDirectWrite::Patch(patch)) = (
        grant("records.application.create"),
        grant("records.application.patch"),
    ) else {
        panic!("native application grants")
    };
    let draft = json!({"owner":"coordinator-reader","status":"draft"});
    let mut current = client
        .create_record(
            &create,
            &BRegCreateRequest::new(draft.as_object().unwrap().clone()).unwrap(),
            &BRegIdempotencyKey::parse("native-application-draft").unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let application = current.value.data.record_id.clone();

    // A read grant does not submit an application.
    let reader = issuer.issue_access_token(
        "application-reader",
        "coordinator-reader",
        "urn:example:applications",
        "applications:read",
        chrono::Utc::now().timestamp() + 300,
    );
    let refused = registry_platform_httputil::reqwest_client()
        .patch(format!(
            "{}/v1/records/applications/{application}?accessProfile=reader",
            breg.base_url
        ))
        .bearer_auth(reader)
        .header("idempotency-key", "native-application-refused")
        .header("if-match", current.metadata.etag().unwrap().as_str())
        .header("content-type", "application/json-patch+json")
        .body(r#"[{"op":"replace","path":"/data/status","value":"submitted"}]"#)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403);
    assert!(breg.hook_deliveries().await.is_empty());

    let submitted = json!({"applicationId":application,"revision":"3","status":"submitted"});
    let mut run = String::new();
    for (step, (status, submitted_at)) in [
        ("draft-edited", None),
        ("submitted", Some("2026-12-01T09:00:00Z")),
        ("changes-requested", None),
        ("submitted", Some("2026-12-09T09:00:00Z")),
    ]
    .into_iter()
    .enumerate()
    {
        let mut change = BRegPatchRequest::builder()
            .replace("status", json!(status))
            .unwrap();
        if let Some(at) = submitted_at {
            change = change.add("submittedAt", json!(at)).unwrap();
        }
        current = client
            .patch_record(
                &patch,
                application.parse().unwrap(),
                current.metadata.etag().unwrap(),
                &change.build().unwrap(),
                &BRegIdempotencyKey::parse(format!("native-application-{step}")).unwrap(),
                BRegRecordFormat::Json,
            )
            .await
            .unwrap();
        // BReg stores an event with the change that causes it, so a draft edit
        // or correction that announced itself would already be counted here.
        let expected = match step {
            0 => vec![],
            _ => vec![("delivered".to_owned(), 1)],
        };
        let deadline = Instant::now() + Duration::from_secs(if step == 1 { 30 } else { 0 });
        while breg.hook_deliveries().await != expected {
            assert!(
                Instant::now() < deadline,
                "unexpected BReg deliveries after step {step}, {status}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if step == 1 {
            // The run reads what was submitted before the office asks for a
            // change. Its public output leaves out the rest of the record.
            let runs = native.read(&issuer, "/v1/runs?limit=100").await;
            assert_eq!(runs["runs"].as_array().unwrap().len(), 1);
            run = format!("/v1/runs/{}", runs["runs"][0]["runId"].as_str().unwrap());
            let deadline = Instant::now() + Duration::from_secs(10);
            let finished = loop {
                let state = native.read(&issuer, &run).await;
                if state["state"] == "finished" {
                    break state;
                }
                assert!(Instant::now() < deadline, "the run did not finish");
                tokio::time::sleep(Duration::from_millis(25)).await;
            };
            assert_eq!(finished["output"], submitted);
        }
    }
    assert_eq!(current.value.data.revision_id, "5");

    let relayed = relay.deliveries.lock().unwrap().clone();
    let [(first, first_body, 204), (second, second_body, 204)] = relayed.as_slice() else {
        panic!("Coordinator accepts the lost delivery and its retry, and nothing else");
    };
    assert_eq!(first["webhook-id"], second["webhook-id"]);
    assert_eq!(first_body, second_body);
    let event: Value = serde_json::from_slice(first_body).unwrap();
    assert_eq!(event["data"]["recordId"], json!(application));
    assert_eq!(event["data"]["revision"], 3);
    let runs = native.read(&issuer, "/v1/runs?limit=100").await;
    assert_eq!(runs["runs"].as_array().unwrap().len(), 1);
    assert!(run.ends_with(runs["runs"][0]["runId"].as_str().unwrap()));
    assert_eq!(native.read(&issuer, &run).await["output"], submitted);

    drop(client);
    breg.finish();
    relay_task.abort();
    native.finish();
    issuer.stop().await;
}
