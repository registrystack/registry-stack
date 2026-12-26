// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "postgres-test")]
#[path = "support/breg_lost_proposals.rs"]
mod breg_lost_proposals;
#[path = "support/breg_service.rs"]
mod breg_service;
mod support;

use breg_service::{Breg, Extension, LostResponse};
use registry_breg_client::{
    BRegCreateBinding, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey, BRegRecordFormat,
    BRegRecordOptions, BaseRegistryClient,
};
use registry_coordinator::{
    adapters::HttpAdapters,
    breg_action,
    protocol::{
        AdapterSet, AttemptCaller, CallOutcome, CallRequest, Operation, ReadyCall,
        ReconciliationOutcome,
    },
    runtime::RuntimeConfig,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

type DispatchedCommands = Vec<(CallRequest, Option<Vec<u8>>)>;

fn breg_connection(
    runtime: &mut registry_coordinator::runtime::RuntimeConfig,
) -> &mut registry_coordinator::runtime::BregConnectionConfig {
    let registry_coordinator::runtime::ConnectionConfig::Breg(connection) =
        runtime.connections.get_mut("applications").unwrap()
    else {
        panic!("BReg connection")
    };
    connection
}

fn action_contract(metadata: &registry_breg_client::BRegMetadata) -> breg_action::ActionContract {
    let action = metadata.select_action("update-item", "writer").unwrap();
    breg_action::ActionContract {
        action_id: action.action_identifier().into(),
        action_revision: action.definition_revision().into(),
        mode: action.mode(),
    }
}

/// Passive observations around real adapters. No response is fabricated and
/// preparation, submission and receipt requests all reach maintained clients.
struct ObservedAdapters {
    native: HttpAdapters,
    dispatched: Arc<Mutex<DispatchedCommands>>,
    reconciled: Arc<Mutex<Vec<CallRequest>>>,
    reviewed: Arc<Mutex<Vec<(String, String)>>>,
}

#[async_trait::async_trait]
impl AdapterSet for ObservedAdapters {
    fn binding_digest(&self) -> &str {
        self.native.binding_digest()
    }
    fn binding_digest_for(&self, workflow: &registry_coordinator::definition::Workflow) -> String {
        self.native.binding_digest_for(workflow)
    }
    async fn prepare(&self, request: &CallRequest) -> Result<Option<Vec<u8>>, CallOutcome> {
        self.native.prepare(request).await
    }
    async fn prepare_reviewed_action(
        &self,
        request: &CallRequest,
        target: &str,
        record_type: &str,
    ) -> Result<Option<Vec<u8>>, CallOutcome> {
        self.reviewed
            .lock()
            .unwrap()
            .push((target.into(), record_type.into()));
        self.native
            .prepare_reviewed_action(request, target, record_type)
            .await
    }
    async fn call(&self, request: &CallRequest) -> CallOutcome {
        self.native.call(request).await
    }
    async fn ready_call<'a>(
        &'a self,
        request: &'a CallRequest,
        prepared: Option<&'a [u8]>,
        final_attempt: bool,
        caller: AttemptCaller<'a>,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        // Keep the native sign-in and the caller the worker saves before sending.
        let ready = self
            .native
            .ready_call(request, prepared, final_attempt, caller)
            .await?;
        self.dispatched
            .lock()
            .unwrap()
            .push((request.clone(), prepared.map(<[u8]>::to_vec)));
        Ok(ready)
    }
    async fn reconcile(
        &self,
        request: &CallRequest,
        accepted: Option<&Value>,
    ) -> ReconciliationOutcome {
        self.reconciled.lock().unwrap().push(request.clone());
        self.native.reconcile(request, accepted).await
    }
}

fn accepted(outcome: CallOutcome) -> Value {
    match outcome {
        CallOutcome::Success(value) => value,
        _ => panic!("native action must succeed"),
    }
}

fn refused(outcome: CallOutcome, expected: &str) {
    match outcome {
        CallOutcome::Refused { code } => assert_eq!(code, expected),
        _ => panic!("expected bounded refusal"),
    }
}

/// The explicit helper builds real BReg binaries before running this test.
/// Unit protocol stubs and the Coordinator durable-state matrix are separate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native BReg prerequisites; run products/coordinator/scripts/test-breg-action.py"]
async fn real_breg_action_recovers_exactly_once_and_rechecks_current_authority() {
    let issuer = support::issuer().await;
    let service = Breg::start(&issuer).await;
    let client = service.client(&issuer);
    let metadata = client.registry_contract(Some("writer")).await.unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.item.create", "writer")
        .unwrap()
    else {
        panic!("native Create binding")
    };
    let seed = client
        .create_record(
            &create,
            &BRegCreateRequest::new(
                json!({"owner":"coordinator-reader", "label":"Before"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .unwrap(),
            &BRegIdempotencyKey::parse("coordinator-native-seed").unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let record = seed.value.data.record_id;
    let refused_request = CallRequest {
        connection: "applications".into(),
        operation: Operation::InvokeBregAction,
        input: json!({"input":{"targetId":record, "label":"Refuse"}}),
        idempotency_key: Some("coordinator-native-refusal".into()),
        operation_contract: Some(action_contract(&metadata.value)),
    };
    let refused_prepared = breg_action::prepare(&client, "writer", &refused_request)
        .await
        .unwrap_or_else(|_| panic!("native refusal preparation"));
    let refusal =
        match breg_action::execute(&client, "writer", &refused_request, &refused_prepared).await {
            CallOutcome::DeclaredRefusal(refusal) => refusal,
            _ => panic!("native declared business refusal"),
        };
    assert_eq!(refusal.refusal_code(), "label-not-eligible");
    assert_eq!(
        serde_json::to_value(&refusal).unwrap(),
        json!({"refusalCode":"label-not-eligible"})
    );
    let read_options = BRegRecordOptions::default()
        .access_profile("writer")
        .unwrap();
    let unchanged = client
        .get_record("items", &record, &read_options)
        .await
        .unwrap();
    assert_eq!(unchanged.value.data.domain_data["label"], "Before");
    assert_eq!(unchanged.value.data.revision_id, "1");
    let mut proxy = LostResponse::start_action(&service.base_url, "update-item");
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let mut runtime = support::config(root.path(), &issuer, &proxy.base_url, "http://127.0.0.1:1");
    runtime.connections.remove("notices");
    breg_connection(&mut runtime).profile = "writer".into();
    let adapters = HttpAdapters::new(&runtime).unwrap();
    let request = CallRequest {
        connection: "applications".into(),
        operation: Operation::InvokeBregAction,
        input: json!({"input":{"targetId":record, "label":"After"}}),
        idempotency_key: Some("coordinator-native-action".into()),
        operation_contract: Some(action_contract(&metadata.value)),
    };
    let prepared = adapters
        .prepare(&request)
        .await
        .unwrap_or_else(|_| panic!("native current metadata and conditions prepare"))
        .unwrap();
    let saved: Value = serde_json::from_slice(&prepared).unwrap();
    let body = saved["body"]
        .as_str()
        .expect("native prepared invocation body");
    let invocation: Value = serde_json::from_str(body).unwrap();
    assert!(
        invocation["preconditions"]["targetId"]["ifMatch"]
            .as_str()
            .is_some(),
        "native preparation includes original target condition"
    );
    assert_eq!(
        saved["idempotency_key"],
        request.idempotency_key.as_deref().unwrap()
    );
    assert!(
        proxy.observations()["commands"]
            .as_array()
            .unwrap()
            .is_empty(),
        "preparation does not mutate"
    );
    let prepared_path = root.path().join("prepared-action");
    support::private_file(&prepared_path, &prepared);
    match adapters.call_prepared(&request, Some(&prepared)).await {
        CallOutcome::Uncertain { code } => assert_eq!(code, "transport-uncertain"),
        _ => panic!("a dropped committed response stays uncertain"),
    }
    let committed = client
        .get_record("items", &record, &read_options)
        .await
        .unwrap();
    assert_eq!(committed.value.data.domain_data["label"], "After");
    assert_eq!(committed.value.data.revision_id, "2");
    let after_loss = proxy.observations();
    assert_eq!(
        after_loss["commands"].as_array().unwrap().len(),
        1,
        "no implicit client retry"
    );
    assert_eq!(after_loss["commands"][0]["responseStatus"], 200);
    let before_reconcile = proxy.observations();
    assert!(!request.operation.supports_read_receipt());
    assert!(matches!(
        adapters
            .reconcile(&request, Some(&json!({"action":"update-item"})))
            .await,
        ReconciliationOutcome::Unresolved { .. }
    ));
    assert_eq!(
        proxy.observations(),
        before_reconcile,
        "no fabricated receipt lookup or mutation during reconciliation"
    );
    drop(adapters);
    drop(prepared);
    let restarted = HttpAdapters::new(&runtime).unwrap();
    let recovered = std::fs::read(prepared_path).unwrap();
    let receipt = accepted(restarted.call_prepared(&request, Some(&recovered)).await);
    assert_eq!(receipt["results"]["item"]["recordId"], record);
    assert_eq!(receipt["results"]["item"]["revision"], 2);
    assert_eq!(
        accepted(restarted.call_prepared(&request, Some(&recovered)).await),
        receipt,
        "same command returns same application receipt"
    );
    let final_record = client
        .get_record("items", &record, &read_options)
        .await
        .unwrap();
    assert_eq!(
        final_record.value.data.revision_id, "2",
        "only one applied patch"
    );
    let observations = proxy.observations();
    let commands = observations["commands"].as_array().unwrap();
    assert_eq!(commands.len(), 3);
    for command in commands {
        assert_eq!(command["key"], "coordinator-native-action");
        assert_eq!(
            command["bodyHash"],
            hex::encode(Sha256::digest(body.as_bytes())),
            "exact native body includes unchanged target conditions"
        );
        assert_eq!(command["responseStatus"], 200);
    }
    let requests = observations["requests"].as_array().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(
                |r| r["path"] == "/v1/actions/update-item/target-conditions?accessProfile=writer"
            )
            .count(),
        1,
        "recovery never replaces original conditions"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r["method"] == "GET" && r["path"] == "/v1/registry?accessProfile=writer")
            .count(),
        4,
        "every execution rechecks current filtered metadata"
    );
    // A real read-only profile has current metadata but no action permission.
    // Protected preparation is evidence, not authority for another profile.
    let mut reader_runtime = runtime.clone();
    breg_connection(&mut reader_runtime).profile = "reader".into();
    let reader = HttpAdapters::new(&reader_runtime).unwrap();
    refused(
        reader.call_prepared(&request, Some(&recovered)).await,
        "action-unavailable",
    );
    let mut changed = request.clone();
    changed.input["input"]["label"] = json!("Different");
    refused(
        restarted.call_prepared(&changed, Some(&recovered)).await,
        "prepared-command-mismatch",
    );
    changed = request.clone();
    changed.idempotency_key = Some("another-key".into());
    refused(
        restarted.call_prepared(&changed, Some(&recovered)).await,
        "prepared-command-mismatch",
    );
    assert_eq!(
        proxy.observations()["commands"].as_array().unwrap().len(),
        3,
        "current authority and exact-command refusals send no mutation"
    );
    reviewed_update_stays_bound_to_its_target(&client, &service, &runtime, &create).await;
    assert_eq!(
        proxy.observations()["commands"].as_array().unwrap().len(),
        3,
        "the reviewed update leaves the original item alone"
    );
    drop(client);
    drop(reader);
    drop(restarted);
    drop(proxy);
    service.finish();
    issuer.stop().await;
}

/// A record type beside the one that the Action writes.
fn with_remarks(registry: &mut Value) {
    registry["recordTypes"]["remark"] = json!({
        "primaryDataset":"synthetic-items", "route":"remarks", "mutationMode":"mutable", "classification":"internal",
        "fields":[{"id":"owner", "type":"string", "required":true, "maximumLength":80, "classification":"internal"}]
    });
    registry["accessProfiles"]["reader"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"recordType":"remark", "operations":["get"], "readableFields":["owner"],
            "rowBoundaries":[{"field":"owner", "claim":"sub", "operator":"equals"}]}),
        );
}

/// A register change that has nothing to do with the Action is activated between
/// a saved command and its request, and the command still goes. After a change of
/// the time zone the register takes no command that was saved before it, no
/// record changes, and a command prepared after the change is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native BReg prerequisites; run products/coordinator/scripts/test-breg-action.py"]
async fn a_saved_command_goes_on_over_a_harmless_activation_and_over_no_other() {
    let issuer = support::issuer().await;
    let mut service = Breg::start_extended(
        &issuer,
        Extension {
            client: "remark-reader",
            extend: with_remarks,
        },
    )
    .await;
    let client = service.client(&issuer);
    let before = client.registry_contract(Some("writer")).await.unwrap();
    let BRegDirectWrite::Create(create) = before
        .value
        .select_direct_write("records.item.create", "writer")
        .unwrap()
    else {
        panic!("native Create binding")
    };
    let record = client
        .create_record(
            &create,
            &BRegCreateRequest::new(
                json!({"owner":"coordinator-reader", "label":"Before"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .unwrap(),
            &BRegIdempotencyKey::parse("coordinator-activation-seed").unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap()
        .value
        .data
        .record_id;
    let mut proxy = LostResponse::observe_action(&service.base_url);
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let mut runtime = support::config(root.path(), &issuer, &proxy.base_url, "http://127.0.0.1:1");
    runtime.connections.remove("notices");
    breg_connection(&mut runtime).profile = "writer".into();
    let adapters = HttpAdapters::new(&runtime).unwrap();
    let update = |key: &str| CallRequest {
        connection: "applications".into(),
        operation: Operation::InvokeBregAction,
        input: json!({"input":{"targetId":record, "label":"After"}}),
        idempotency_key: Some(key.into()),
        operation_contract: Some(action_contract(&before.value)),
    };
    let prepare = |request: CallRequest| {
        let adapters = &adapters;
        async move {
            let prepared = adapters
                .prepare(&request)
                .await
                .unwrap_or_else(|_| panic!("the command prepares"))
                .unwrap();
            (request, prepared)
        }
    };
    let (saved, prepared) = prepare(update("coordinator-before-the-changes")).await;
    let (held, held_command) = prepare(update("coordinator-held-command")).await;

    service
        .activate(|registry| {
            registry["recordTypes"]["remark"]["fields"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id":"note", "type":"string", "maximumLength":80, "classification":"internal"}));
        })
        .await;
    let harmless = service.client(&issuer);
    let harmless = harmless.registry_contract(Some("writer")).await.unwrap();
    assert_ne!(
        harmless.value.registry_revision(),
        before.value.registry_revision()
    );
    let mut ready = adapters
        .ready_call(&saved, Some(&prepared), false, AttemptCaller::Service)
        .await
        .unwrap_or_else(|_| panic!("the register continues from the saved one"));
    let change = ready.take_register_change().unwrap();
    assert_eq!(
        (
            change.prepared_registry_revision.as_str(),
            change.current_registry_revision.as_str()
        ),
        (
            before.value.registry_revision(),
            harmless.value.registry_revision()
        )
    );
    accepted(ready.go().await);

    service
        .activate(|registry| registry["project"]["timezone"] = json!("Asia/Colombo"))
        .await;
    let client = service.client(&issuer);
    let after = client.registry_contract(Some("writer")).await.unwrap();
    assert_eq!(
        action_contract(&after.value).action_revision,
        action_contract(&before.value).action_revision,
        "the Action itself did not change"
    );
    let sent = proxy.observations()["commands"].clone();
    refused(
        adapters.call_prepared(&held, Some(&held_command)).await,
        "prepared-command-mismatch",
    );
    assert_eq!(proxy.observations()["commands"], sent);
    let read_options = BRegRecordOptions::default()
        .access_profile("writer")
        .unwrap();
    let revision = || async {
        let data = client
            .get_record("items", &record, &read_options)
            .await
            .unwrap()
            .value
            .data;
        assert_eq!(data.domain_data["label"], "After");
        data.revision_id
    };
    assert_eq!(revision().await, "2", "only the first command wrote");

    // A new case with the same saved contract is taken.
    let (next, prepared) = prepare(update("coordinator-after-the-changes")).await;
    accepted(adapters.call_prepared(&next, Some(&prepared)).await);
    assert_eq!(revision().await, "3");
    drop(client);
    drop(adapters);
    drop(proxy);
    service.finish();
    issuer.stop().await;
}

/// The answer of a call is lost, and the register then changes twice. After an
/// added field the repeat gets the first answer. After a new hook that only
/// informs the register refuses the repeat, which says nothing about the first
/// call. The record is written once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native BReg prerequisites; run products/coordinator/scripts/test-breg-action.py"]
async fn a_lost_answer_comes_back_over_an_added_field_and_not_over_a_new_hook() {
    let issuer = support::issuer().await;
    // Nothing listens there. The hook only has to change the register.
    let mut service = Breg::start_events(&issuer, "http://127.0.0.1:9").await;
    let client = service.client(&issuer);
    let before = client.registry_contract(Some("writer")).await.unwrap();
    let BRegDirectWrite::Create(create) = before
        .value
        .select_direct_write("records.item.create", "writer")
        .unwrap()
    else {
        panic!("native Create binding")
    };
    let record = client
        .create_record(
            &create,
            &BRegCreateRequest::new(
                json!({"owner":"coordinator-reader", "label":"Before"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .unwrap(),
            &BRegIdempotencyKey::parse("coordinator-lost-answer-seed").unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap()
        .value
        .data
        .record_id;
    let mut proxy = LostResponse::start_action(&service.base_url, "update-item");
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let mut runtime = support::config(root.path(), &issuer, &proxy.base_url, "http://127.0.0.1:1");
    runtime.connections.remove("notices");
    breg_connection(&mut runtime).profile = "writer".into();
    let adapters = HttpAdapters::new(&runtime).unwrap();
    let request = CallRequest {
        connection: "applications".into(),
        operation: Operation::InvokeBregAction,
        input: json!({"input":{"targetId":record, "label":"After"}}),
        idempotency_key: Some("coordinator-lost-answer".into()),
        operation_contract: Some(action_contract(&before.value)),
    };
    let prepared = adapters
        .prepare(&request)
        .await
        .unwrap_or_else(|_| panic!("the command prepares"))
        .unwrap();
    match adapters.call_prepared(&request, Some(&prepared)).await {
        CallOutcome::Uncertain { code } => assert_eq!(code, "transport-uncertain"),
        _ => panic!("a lost answer stays uncertain"),
    }

    service
        .activate(|registry| {
            registry["recordTypes"]["item"]["fields"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id":"note", "type":"string", "maximumLength":80, "classification":"internal"}));
        })
        .await;
    let client = service.client(&issuer);
    let harmless = client.registry_contract(Some("writer")).await.unwrap();
    assert_ne!(
        action_contract(&harmless.value).action_revision,
        action_contract(&before.value).action_revision
    );
    let send_again = || async {
        let mut ready = adapters
            .ready_call(&request, Some(&prepared), false, AttemptCaller::Service)
            .await
            .unwrap_or_else(|_| panic!("the register continues from the saved one"));
        ready.take_register_change().unwrap();
        ready.go().await
    };
    let receipt = accepted(send_again().await);
    assert_eq!(receipt["results"]["item"]["recordId"], record);
    assert_eq!(receipt["results"]["item"]["revision"], 2);

    service
        .activate(|registry| {
            registry["recordTypes"]["item"]["hooks"] = json!([{
                "id":"item-changed", "phase":"after", "trigger":"patched", "projection":["label"],
                "handler":{"type":"url", "destinationId":"coordinator"}
            }]);
        })
        .await;
    refused(send_again().await, "product-refused");
    let observations = proxy.observations();
    let commands = observations["commands"].as_array().unwrap();
    let statuses: Vec<_> = commands
        .iter()
        .map(|command| command["responseStatus"].clone())
        .collect();
    assert_eq!(statuses, [json!(200), json!(200), json!(409)]);
    assert!(commands
        .iter()
        .all(|command| command["bodyHash"] == commands[0]["bodyHash"]));
    let client = service.client(&issuer);
    let written = client
        .get_record(
            "items",
            &record,
            &BRegRecordOptions::default()
                .access_profile("writer")
                .unwrap(),
        )
        .await
        .unwrap()
        .value
        .data;
    assert_eq!(written.domain_data["label"], "After");
    assert_eq!(written.revision_id, "2", "only the first call wrote");
    drop(client);
    drop(adapters);
    drop(proxy);
    service.finish();
    issuer.stop().await;
}

/// The register names its own input and record type. Another record keeps the
/// authoritative writes to the original item unchanged.
async fn reviewed_update_stays_bound_to_its_target(
    client: &BaseRegistryClient,
    service: &Breg,
    runtime: &RuntimeConfig,
    create: &BRegCreateBinding,
) {
    let record = client
        .create_record(
            create,
            &BRegCreateRequest::new(
                json!({"owner":"coordinator-reader", "label":"Before"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .unwrap(),
            &BRegIdempotencyKey::parse("coordinator-reviewed-seed").unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap()
        .value
        .data
        .record_id;
    let metadata = client.registry_contract(Some("writer")).await.unwrap();
    let update = |label: &str, key: &str| CallRequest {
        connection: "applications".into(),
        operation: Operation::InvokeBregAction,
        input: json!({"input":{"targetId":record, "label":label}}),
        idempotency_key: Some(key.into()),
        operation_contract: Some(action_contract(&metadata.value)),
    };
    let mut proxy = LostResponse::observe_action(&service.base_url);
    let mut runtime = runtime.clone();
    breg_connection(&mut runtime).base_url = proxy.base_url.parse().unwrap();
    let adapters = HttpAdapters::new(&runtime).unwrap();
    let request = update("Reviewed", "coordinator-reviewed-action");
    for (target, record_type) in [("applicationId", "item"), ("targetId", "items")] {
        match adapters
            .prepare_reviewed_action(&request, target, record_type)
            .await
        {
            Err(outcome) => refused(outcome, "target-conditions-mismatch"),
            Ok(_) => panic!("{target} on {record_type} must be refused"),
        }
    }
    assert_eq!(proxy.observations()["commands"], json!([]));
    let prepared = match adapters
        .prepare_reviewed_action(&request, "targetId", "item")
        .await
    {
        Ok(Some(prepared)) => prepared,
        Ok(None) => panic!("a reviewed update must be prepared"),
        Err(CallOutcome::Refused { code }) => panic!("reviewed update refused: {code}"),
        Err(_) => panic!("reviewed update must prepare"),
    };
    let saved: Value = serde_json::from_slice(&prepared).unwrap();
    let invocation: Value = serde_json::from_str(saved["body"].as_str().unwrap()).unwrap();
    let conditions = invocation["preconditions"].as_object().unwrap();
    assert_eq!(conditions.len(), 1, "one reviewed target");
    assert!(conditions["targetId"]["ifMatch"].as_str().is_some());
    assert_eq!(proxy.observations()["commands"], json!([]));

    // Two later writes restore the label but not the reviewed revision.
    for (label, key) in [
        ("Changed", "coordinator-reviewed-change"),
        ("Before", "coordinator-reviewed-restore"),
    ] {
        let request = update(label, key);
        let prepared = breg_action::prepare(client, "writer", &request)
            .await
            .unwrap_or_else(|_| panic!("later change prepares"));
        accepted(breg_action::execute(client, "writer", &request, &prepared).await);
    }
    let read_options = BRegRecordOptions::default()
        .access_profile("writer")
        .unwrap();
    let current = || async {
        let data = client
            .get_record("items", &record, &read_options)
            .await
            .unwrap()
            .value
            .data;
        (data.domain_data["label"].clone(), data.revision_id)
    };
    assert_eq!(current().await, (json!("Before"), "3".into()));
    refused(
        adapters.call_prepared(&request, Some(&prepared)).await,
        "product-refused",
    );
    let commands = proxy.observations()["commands"].clone();
    assert_eq!(commands.as_array().unwrap().len(), 1);
    assert_eq!(commands[0]["responseStatus"], 412);
    assert_eq!(current().await, (json!("Before"), "3".into()));

    // The same update succeeds once it is prepared from the current record.
    let request = update("Reviewed", "coordinator-reviewed-again");
    let prepared = match adapters
        .prepare_reviewed_action(&request, "targetId", "item")
        .await
    {
        Ok(Some(prepared)) => prepared,
        _ => panic!("the current record prepares"),
    };
    accepted(adapters.call_prepared(&request, Some(&prepared)).await);
    assert_eq!(current().await, (json!("Reviewed"), "4".into()));
}

async fn make_retry_due(url: &str, namespace: &str, run: uuid::Uuid) {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
        .await
        .unwrap();
    let task = tokio::spawn(connection);
    let count = client.execute(
        &format!("UPDATE {namespace}.jobs SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND state='pending'"),
        &[&run],
    ).await.unwrap();
    assert_eq!(count, 1, "the worker scheduled the repeat");
    drop(client);
    task.await.unwrap().unwrap();
}

/// Real Worker checkpoints cross two separately served products. Recreating
/// Worker, Store and adapters here is object reconstruction, not a process
/// crash/restart. The existing process_restart target covers process behavior.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native BReg/Messaging prerequisites; run products/coordinator/scripts/test-breg-action.py"]
async fn worker_reconstruction_recovers_notice_after_one_real_breg_action() {
    use registry_coordinator::{
        definition::Definition,
        store::{Actor, Store},
        worker::Worker,
    };
    let issuer = support::issuer().await;
    let service = Breg::start(&issuer).await;
    let messaging = support::messaging::Messaging::start(&issuer).await;
    let client = service.client(&issuer);
    let metadata = client.registry_contract(Some("writer")).await.unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.item.create", "writer")
        .unwrap()
    else {
        panic!("native Create binding")
    };
    let seed = |key: &'static str| {
        let request = BRegCreateRequest::new(
            json!({"owner":"coordinator-reader", "label":"Before"})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        let (client, create) = (&client, &create);
        async move {
            let key = BRegIdempotencyKey::parse(key).unwrap();
            client
                .create_record(create, &request, &key, BRegRecordFormat::Json)
                .await
                .unwrap()
                .value
                .data
                .record_id
        }
    };
    let record = seed("coordinator-worker-seed").await;
    let mut action_proxy = LostResponse::start_action(&service.base_url, "set-label");
    let mut notice_proxy = LostResponse::start_notice(&messaging.base_url);
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let mut runtime = support::config(
        root.path(),
        &issuer,
        &action_proxy.base_url,
        &notice_proxy.base_url,
    );
    breg_connection(&mut runtime).profile = "writer".into();
    std::fs::copy(
        service
            .root
            .join("action-contracts/generated/action-contracts.json"),
        root.path().join("breg.contract.json"),
    )
    .unwrap();
    std::fs::write(root.path().join("workflow.yaml"),r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: native-action-notice-proof, version: "1"}
contracts:
  source: {type: breg, source: breg.contract.json}
types:
  run-input:
    type: object
    additionalProperties: false
    required: [recordId]
    properties: {recordId: {type: string, format: uuid}}
  accepted-output:
    type: object
    additionalProperties: false
    required: [actionApplicationId, messageId]
    properties:
      actionApplicationId: {type: string, format: uuid}
      messageId: {type: string, format: uuid}
operations:
  read: {uses: breg.read-record/v1, connection: applications}
  act: {uses: breg.invoke-action/v1, connection: applications, action: {contract: source, id: update-item}}
  notify: {uses: messaging.submit-message/v1, connection: notices}
transforms:
  notice_request:
    runtime: rhai
    source: functions.rhai
    entrypoint: notice_request
    inputs: {action: {operationOutput: act}}
    output: {operationInput: notify}
  result:
    runtime: rhai
    source: functions.rhai
    entrypoint: result
    inputs: {action: {operationOutput: act}, notice: {operationOutput: notify}}
    output: {typeRef: accepted-output}
workflow:
  input: {typeRef: run-input}
  deadlineSeconds: 300
  procedure: procedure.bpmn
  processId: update-item
  bindings:
    read-item:
      type: call
      operation: read
      input:
        type: fields
        fields:
          collection: {type: literal, value: items}
          recordId: {type: input, path: /recordId}
    act:
      type: call
      operation: act
      ifUnchanged: read-item
      input:
        type: fields
        fields:
          input:
            type: fields
            fields:
              targetId: {type: step, step: read-item, path: /data/recordId}
              label: {type: literal, value: After}
    notify:
      type: call
      operation: notify
      input: {type: transform, transform: notice_request, inputs: {action: {type: step, step: act}}}
    done:
      type: finish
      outcome: accepted
      output: {type: transform, transform: result, inputs: {action: {type: step, step: act}, notice: {type: step, step: notify}}}
  outcomes:
    accepted: {typeRef: accepted-output}
"#).unwrap();
    std::fs::write(
        root.path().join("functions.rhai"),
        r#"
fn notice_request(args) {
    #{senderProfile: "transactional", to: #{email: "person@example.invalid"},
      template: #{id: "application-follow-up", version: "1"}, locale: "en",
      data: #{applicationReference: args.action.applicationId}}
}
fn result(args) {
    #{actionApplicationId: args.action.applicationId, messageId: args.notice.id}
}
"#,
    )
    .unwrap();
    std::fs::write(
        root.path().join("procedure.bpmn"),
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="https://example.org/update-item">
  <process id="update-item" isExecutable="true">
    <startEvent id="start"/>
    <serviceTask id="read-item" name="Read the item"/>
    <serviceTask id="act" name="Update the item"/>
    <serviceTask id="notify" name="Send the notice"/>
    <endEvent id="done" name="Updated"/>
    <sequenceFlow id="to-read" sourceRef="start" targetRef="read-item"/>
    <sequenceFlow id="to-act" sourceRef="read-item" targetRef="act"/>
    <sequenceFlow id="to-notify" sourceRef="act" targetRef="notify"/>
    <sequenceFlow id="to-done" sourceRef="notify" targetRef="done"/>
  </process>
</definitions>"#,
    )
    .unwrap();
    // BReg exports the scripted update with an optional result. Reject it
    // while checking the project, before the worker can attempt a write.
    let error = Definition::load(root.path())
        .err()
        .expect("optional result");
    assert_eq!(error.code, "coordinator.procedure.binding");
    assert_eq!(
        error.field.as_deref(),
        Some("/workflow/bindings/act/ifUnchanged")
    );
    let workflow = root.path().join("workflow.yaml");
    let source = std::fs::read_to_string(&workflow).unwrap();
    std::fs::write(
        workflow,
        source.replace("id: update-item}", "id: set-label}"),
    )
    .unwrap();
    let definition = Definition::load(root.path()).unwrap();
    let dispatched = Arc::new(Mutex::new(Vec::new()));
    let reconciled = Arc::new(Mutex::new(Vec::new()));
    let reviewed = Arc::new(Mutex::new(Vec::new()));
    let observe = || {
        Arc::new(ObservedAdapters {
            native: HttpAdapters::new(&runtime).unwrap(),
            dispatched: dispatched.clone(),
            reconciled: reconciled.clone(),
            reviewed: reviewed.clone(),
        })
    };
    let adapters = observe();
    let binding = adapters.binding_digest_for(&definition.workflow);
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").unwrap();
    let store = Arc::new(
        Store::connect(&url, &runtime.namespace)
            .await
            .unwrap()
            .with_connections(&runtime.connections),
    );
    store.migrate().await.unwrap();
    let owner = Actor {
        issuer: "https://institution.example.invalid".into(),
        subject: "producer".into(),
        client_id: "producer-client".into(),
        operator: false,
    };
    let input = json!({"recordId":record});
    let run = store
        .admit_owned(
            &definition,
            input.clone(),
            &owner,
            "worker-native-start",
            &binding,
        )
        .await
        .unwrap();
    let worker = Worker::new(store.clone(), adapters.clone());
    assert!(worker.tick().await.unwrap(), "read step executes");
    assert!(worker.tick().await.unwrap(), "action step executes");
    let lost = store.inspect_owned(run, &binding, &owner).await.unwrap();
    assert_eq!(lost.run.step, "act");
    assert_eq!(lost.run.state, "running");
    assert!(lost.run.next_due_at.is_some());
    assert_eq!(
        lost.run.failure_code.as_deref(),
        Some("transport-uncertain")
    );
    assert!(lost.run.uncertain);
    assert!(
        !worker.tick().await.unwrap(),
        "the action waits until its scheduled repeat"
    );
    assert_eq!(messaging.count().await, 0, "no notice before the receipt");
    assert_eq!(
        *reviewed.lock().unwrap(),
        [("targetId".into(), "item".into())]
    );
    let guarded = action_proxy.observations();
    let read = format!("/v1/records/items/{record}?accessProfile=writer");
    let sequence: Vec<_> = guarded["requests"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|request| request["path"].as_str())
        .filter(|path| *path != "/v1/registry?accessProfile=writer")
        .collect();
    assert_eq!(
        sequence,
        [
            read.as_str(),
            "/v1/actions/set-label/target-conditions?accessProfile=writer",
            read.as_str(),
            "/v1/actions/set-label?accessProfile=writer",
        ],
        "the condition is held before the fresh read and the write"
    );
    // The register is still down when the first repeat checks its binding.
    // Make the repeat due instead of sleeping through the pause.
    action_proxy.set_available(false);
    make_retry_due(&url, &runtime.namespace, run).await;
    assert!(worker.tick().await.unwrap());
    let down = store.status_owned(run, &owner).await.unwrap();
    assert_eq!(down.failure_code.as_deref(), Some("transport-unavailable"));
    assert_eq!(down.state, "running");
    assert!(down.uncertain);
    assert!(down.next_due_at.unwrap() > chrono::Utc::now() + chrono::TimeDelta::seconds(25));
    assert_eq!(messaging.count().await, 0);
    action_proxy.set_available(true);
    drop(worker);
    drop(store);
    drop(adapters);
    let store = Arc::new(
        Store::connect(&url, &runtime.namespace)
            .await
            .unwrap()
            .with_connections(&runtime.connections),
    );
    let adapters = observe();
    let observe_reason = registry_coordinator::reason::CoordinatorReason {
        reason_code: registry_coordinator::reason::CoordinatorReasonCode::ResponseLost,
        operator_reference: Some(
            registry_coordinator::reason::OperatorReference::parse("observe-original-notice")
                .unwrap(),
        ),
    };
    make_retry_due(&url, &runtime.namespace, run).await;
    let worker = Worker::new(store.clone(), adapters.clone());
    assert!(worker.tick().await.unwrap(), "frozen action recovers");
    assert_eq!(
        store.status_owned(run, &owner).await.unwrap().step,
        "notify"
    );
    assert!(worker.tick().await.unwrap(), "notice step executes");
    let attention = store.inspect_owned(run, &binding, &owner).await.unwrap();
    assert_eq!(attention.run.state, "attention");
    assert_eq!(attention.run.step, "notify");
    assert!(attention.run.uncertain);
    assert!(attention.steps.iter().any(|step| step.step == "act"
        && step.state == "delivered"
        && step.command_prepared
        && !step.uncertain));
    assert!(attention
        .steps
        .iter()
        .any(|step| step.step == "notify" && step.command_prepared && step.uncertain));
    assert_eq!(
        messaging.count().await,
        1,
        "notice committed before lost response"
    );
    assert!(
        !worker.tick().await.unwrap(),
        "uncertain notice is not retried automatically"
    );
    let (action_request, prepared, notice_request) = {
        let calls = dispatched.lock().unwrap();
        assert_eq!(
            calls
                .iter()
                .map(|call| call.0.operation)
                .collect::<Vec<_>>(),
            [
                Operation::ReadRecord,
                Operation::InvokeBregAction,
                Operation::InvokeBregAction,
                Operation::SubmitMessage,
            ]
        );
        assert_eq!(
            serde_json::to_value(&calls[1].0).unwrap(),
            serde_json::to_value(&calls[2].0).unwrap()
        );
        assert_eq!(calls[1].1, calls[2].1, "recovery reuses the frozen bytes");
        assert!(calls[3].1.is_none());
        (
            calls[1].0.clone(),
            calls[1].1.clone().unwrap(),
            calls[3].0.clone(),
        )
    };
    assert!(action_request
        .idempotency_key
        .as_ref()
        .is_some_and(|key| !key.is_empty() && key != "worker-native-start"));
    assert_ne!(
        action_request.idempotency_key,
        notice_request.idempotency_key
    );
    let saved: Value = serde_json::from_slice(&prepared).unwrap();
    let action_body = saved["body"].as_str().unwrap();
    let body: Value = serde_json::from_str(action_body).unwrap();
    assert!(body["preconditions"]["targetId"]["ifMatch"]
        .as_str()
        .is_some());
    let actions_before_reconstruction = action_proxy.observations();
    let commands = actions_before_reconstruction["commands"]
        .as_array()
        .unwrap();
    assert_eq!(commands.len(), 2, "one lost reply and its exact repeat");
    for command in commands {
        assert_eq!(
            command["key"],
            action_request.idempotency_key.as_deref().unwrap()
        );
        assert_eq!(
            command["bodyHash"],
            hex::encode(Sha256::digest(action_body.as_bytes()))
        );
        assert_eq!(command["responseStatus"], 200);
    }
    assert_eq!(
        reviewed.lock().unwrap().len(),
        1,
        "recovery takes no new condition"
    );
    let notice_before_reconstruction = notice_proxy.observations();
    assert_eq!(
        notice_before_reconstruction["commands"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        notice_before_reconstruction["commands"][0]["responseStatus"],
        202
    );
    assert_eq!(
        notice_before_reconstruction["commands"][0]["key"],
        notice_request.idempotency_key.as_deref().unwrap()
    );
    drop(worker);
    drop(store);
    drop(adapters);
    let reopened = Arc::new(
        Store::connect(&url, &runtime.namespace)
            .await
            .unwrap()
            .with_connections(&runtime.connections),
    );
    let adapters = observe();
    assert_eq!(adapters.binding_digest_for(&definition.workflow), binding);
    let observed = reopened
        .reconcile_owned(run, &binding, &owner, &observe_reason, adapters.as_ref())
        .await
        .unwrap();
    assert!(
        !observed.run.uncertain,
        "real receipt settles the original notice"
    );
    assert_eq!(observed.run.step, "done");
    {
        let original = reconciled.lock().unwrap();
        assert_eq!(original.len(), 1);
        assert_eq!(
            serde_json::to_value(&original[0]).unwrap(),
            serde_json::to_value(&notice_request).unwrap(),
            "reopened Store supplies the exact original input/key"
        );
    }
    let worker = Worker::new(reopened.clone(), adapters.clone());
    assert!(
        worker.tick().await.unwrap(),
        "finish after authoritative receipt"
    );
    let finished = reopened.status_owned(run, &owner).await.unwrap();
    assert_eq!(finished.state, "finished");
    assert_eq!(finished.outcome.as_deref(), Some("accepted"));
    assert_eq!(
        finished.output.as_ref().unwrap()["actionApplicationId"],
        notice_request.input["data"]["applicationReference"]
    );
    assert!(finished.output.as_ref().unwrap()["messageId"]
        .as_str()
        .is_some());
    assert_eq!(
        reopened
            .admit_owned(&definition, input, &owner, "worker-native-start", &binding)
            .await
            .unwrap(),
        run,
        "duplicate start after reconstruction returns original run"
    );
    assert!(!worker.tick().await.unwrap());
    assert_eq!(
        dispatched.lock().unwrap().len(),
        4,
        "completed action and original notice never resubmit"
    );
    assert_eq!(
        action_proxy.observations(),
        actions_before_reconstruction,
        "completed BReg step performs no further request"
    );
    let notices = notice_proxy.observations();
    assert_eq!(
        notices["commands"], notice_before_reconstruction["commands"],
        "receipt recovery sends no notice submission"
    );
    let receipt_requests: Vec<_> = notices["requests"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|request| request["path"] == "/v1/messages/receipt")
        .collect();
    assert_eq!(receipt_requests.len(), 1);
    assert_eq!(
        receipt_requests[0]["key"],
        notice_before_reconstruction["commands"][0]["key"]
    );
    assert_eq!(
        receipt_requests[0]["bodyHash"], notice_before_reconstruction["commands"][0]["bodyHash"],
        "real receipt lookup uses exact original notice body"
    );
    assert_eq!(messaging.count().await, 1);
    let read_options = BRegRecordOptions::default()
        .access_profile("writer")
        .unwrap();
    let current = client
        .get_record("items", &record, &read_options)
        .await
        .unwrap();
    assert_eq!(
        current.value.data.revision_id, "2",
        "one BReg patch despite action and notice recovery/duplicate start"
    );
    assert_eq!(current.value.data.domain_data["label"], "After");

    // Restoring the label does not restore the revision this run has read.
    let changed = seed("coordinator-worker-changed-seed").await;
    let held = reopened
        .admit_owned(
            &definition,
            json!({"recordId":changed}),
            &owner,
            "worker-native-changed",
            &binding,
        )
        .await
        .unwrap();
    assert!(worker.tick().await.unwrap(), "read step executes");
    for label in ["Changed", "Before"] {
        let request = CallRequest {
            connection: "applications".into(),
            operation: Operation::InvokeBregAction,
            input: json!({"input":{"targetId":changed, "label":label}}),
            idempotency_key: Some(format!("coordinator-worker-{label}")),
            operation_contract: Some(action_contract(&metadata.value)),
        };
        let prepared = breg_action::prepare(&client, "writer", &request)
            .await
            .unwrap_or_else(|_| panic!("later change prepares"));
        accepted(breg_action::execute(&client, "writer", &request, &prepared).await);
    }
    assert!(worker.tick().await.unwrap(), "guarded step executes");
    let refusal = reopened
        .inspect_owned(held, &binding, &owner)
        .await
        .unwrap();
    assert_eq!(refusal.run.step, "act");
    assert_eq!(refusal.run.state, "attention");
    assert_eq!(
        refusal.run.failure_code.as_deref(),
        Some("target-conditions-mismatch")
    );
    assert!(!refusal.run.uncertain);
    assert_eq!(
        action_proxy.observations()["commands"],
        actions_before_reconstruction["commands"],
        "a changed record receives no command"
    );
    let unchanged = client
        .get_record("items", &changed, &read_options)
        .await
        .unwrap();
    assert_eq!(unchanged.value.data.revision_id, "3");
    assert_eq!(messaging.count().await, 1);
    drop(worker);
    drop(reopened);
    drop(adapters);
    let (admin, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .unwrap();
    let task = tokio::spawn(connection);
    admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", runtime.namespace))
        .await
        .unwrap();
    task.abort();
    drop(notice_proxy);
    drop(action_proxy);
    drop(client);
    messaging.stop().await;
    service.finish();
    issuer.stop().await;
}
