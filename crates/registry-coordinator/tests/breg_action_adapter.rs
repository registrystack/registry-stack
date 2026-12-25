// SPDX-License-Identifier: Apache-2.0
mod support;

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

use async_trait::async_trait;
use registry_breg_client::{
    BRegActionMode, BRegProblemCode, BaseRegistryClient, BaseRegistryClientConfig, BearerToken,
    TokenError, TokenProvider,
};
use registry_coordinator::{
    adapters::HttpAdapters,
    breg_action::{execute, prepare, ActionContract},
    contracts::contract,
    protocol::{
        AdapterSet, AttemptCaller, CallOutcome, CallRequest, Operation, ReconciliationOutcome,
    },
};
use registry_platform_testing::TestAuthorizationServer;
use serde_json::{json, Value};
use wiremock::{
    matchers::{method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

const RECORD: &str = "00000000-0000-4000-8000-000000000001";
const APPLICATION: &str = "00000000-0000-4000-8000-000000000002";
const REVISION: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FINGERPRINT: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TRACE: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const CONDITION: &str = "\"original-condition-canary\"";

#[derive(Default)]
struct CountingToken(AtomicUsize);

#[async_trait]
impl TokenProvider for CountingToken {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        BearerToken::new("synthetic-action-token")
    }
}

fn client(server: &MockServer, token: Arc<CountingToken>) -> BaseRegistryClient {
    BaseRegistryClient::new(
        BaseRegistryClientConfig::new_without_peer_policy(
            format!("{}/tenant/base/", server.uri()).parse().unwrap(),
        )
        .with_token_provider(token)
        .with_maximum_mutation_retries(0),
    )
    .unwrap()
}

fn request() -> CallRequest {
    CallRequest {
        connection: "applications".into(),
        operation: Operation::InvokeBregAction,
        input: json!({"input":{"targetId": RECORD, "label":"Original"}}),
        idempotency_key: Some("durable-action-key".into()),
        operation_contract: Some(ActionContract {
            action_id: "update-item".into(),
            action_revision: FINGERPRINT.into(),
            mode: BRegActionMode::Immediate,
        }),
    }
}

fn metadata() -> Value {
    json!({
        "id":"fixture-registry", "version":"1", "revision":REVISION,
        "metadataVersion":"2", "recordTypes":[], "operations":[],
        "actions":[{
            "id":"update-item", "route":"/v1/actions/update-item",
            "conditionRoute":"/v1/actions/update-item/target-conditions",
            "apiName":"updateItem", "revision":FINGERPRINT, "display":{}, "execution":{"mode":"immediate"},
            "inputMode":"fixed", "maximumInputStringBytes":null,
            "inputs":[
                {"id":"target", "apiName":"targetId", "required":true,
                 "nullable":false, "classification":"internal",
                 "schema":{"type":"string", "format":"uuid"},
                 "fieldType":{"type":"reference", "target":"item", "onDelete":"restrict"}},
                {"id":"label", "apiName":"label", "required":true,
                 "nullable":false, "classification":"internal",
                 "schema":{"type":"string", "minLength":1, "maxLength":16},
                 "fieldType":{"type":"string", "minimumLength":1, "maximumLength":16}}
            ],
            "referenceInputs":[{"input":"target", "apiName":"targetId", "targetRecordType":"item"}],
            "requiredConditionKeys":["targetId"],
            "resultEffects":[{"effect":"item", "recordType":"item", "operation":"patch"}],
            "access":{"selectedProfile":"writer"},
            "routes":{
                "invoke":{"method":"POST", "path":"/v1/actions/update-item",
                    "operationId":"actions.update-item.invoke", "requiresIdempotencyKey":true,
                    "inputSchema":"action-update-item-invoke-input",
                    "responseSchema":"action-update-item-invoke-response"},
                "targetConditions":{"method":"POST", "path":"/v1/actions/update-item/target-conditions",
                    "operationId":"actions.update-item.target-conditions", "requiresIdempotencyKey":false,
                    "inputSchema":"action-update-item-target-conditions-input",
                    "responseSchema":"action-update-item-target-conditions-response"}
            },
            "bounds":{"maximumTargets":16, "maximumFieldMutations":128, "maximumSnapshotBytes":2097152}
        }]
    })
}

fn receipt() -> Value {
    json!({"action":"update-item", "applicationId":APPLICATION,
        "results":{"item":{"recordType":"item", "recordId":RECORD, "revision":2}}})
}

fn response(value: Value) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("traceparent", TRACE)
        .insert_header("cache-control", "no-store")
        .insert_header("vary", "authorization, accept")
        .set_body_json(value)
}

async fn authority(server: &MockServer) -> Arc<Mutex<Value>> {
    let metadata = Arc::new(Mutex::new(metadata()));
    let current = metadata.clone();
    Mock::given(method("GET"))
        .and(path("/tenant/base/v1/registry"))
        .and(query_param("accessProfile", "writer"))
        .respond_with(move |_: &wiremock::Request| response(current.lock().unwrap().clone()))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/tenant/base/v1/actions/update-item/target-conditions",
        ))
        .and(query_param("accessProfile", "writer"))
        .respond_with(response(
            json!({"preconditions":{"targetId":{"ifMatch":CONDITION}}}),
        ))
        .expect(1)
        .mount(server)
        .await;
    metadata
}

fn refusal(outcome: CallOutcome, expected: &str) {
    match outcome {
        CallOutcome::Refused { code } => assert_eq!(code, expected),
        _ => panic!("expected a bounded refusal"),
    }
}

/// The applicant drives a Proposal in the Base Registry Engine. A pin to a
/// Proposal Action is refused before any mutation request, even when the live
/// contract still declares the same Proposal Action.
#[tokio::test]
async fn a_proposal_mode_pin_is_refused_before_any_mutation_request() {
    let server = MockServer::start().await;
    let mut contract = metadata();
    let action = &mut contract["actions"][0];
    action["execution"]["mode"] = json!("proposal");
    action["conditionRoute"] = Value::Null;
    action["requiredConditionKeys"] = json!([]);
    let mut start = action["routes"]["invoke"].take();
    start["operationId"] = json!("actions.update-item.start");
    action["routes"] = json!({"start":start});
    Mock::given(method("GET"))
        .and(path("/tenant/base/v1/registry"))
        .respond_with(response(contract))
        .mount(&server)
        .await;
    let client = client(&server, Arc::new(CountingToken::default()));
    let mut command = request();
    command.operation_contract.as_mut().unwrap().mode = BRegActionMode::Proposal;
    match prepare(&client, "writer", &command).await {
        Err(outcome) => refusal(outcome, "action-unavailable"),
        Ok(_) => panic!("a Proposal Action pin is refused"),
    }
    assert!(server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .all(|request| request.method == "GET"));
}

#[tokio::test]
async fn specialized_input_cannot_select_another_action_or_omit_its_pin() {
    let server = MockServer::start().await;
    let client = client(&server, Arc::new(CountingToken::default()));
    let mut command = request();
    command.input["action"] = json!("another-action");
    match prepare(&client, "writer", &command).await {
        Err(outcome) => refusal(outcome, "invalid-command"),
        Ok(_) => panic!("selector input is forbidden"),
    }
    let mut command = request();
    command.operation_contract = None;
    match prepare(&client, "writer", &command).await {
        Err(outcome) => refusal(outcome, "action-contract-missing"),
        Ok(_) => panic!("missing package pin is forbidden"),
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn prepared_action_survives_client_restart_without_refreshing_conditions_or_retrying_inside_attempt(
) {
    let server = MockServer::start().await;
    authority(&server).await;
    let mutations = Arc::new(AtomicUsize::new(0));
    let count = mutations.clone();
    Mock::given(method("POST"))
        .and(path("/tenant/base/v1/actions/update-item"))
        .and(query_param("accessProfile", "writer"))
        .respond_with(move |_: &wiremock::Request| {
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                // Acceptance could precede this corrupted reply. It must stay
                // uncertain and await an explicit durable retry.
                response(json!({"private-response-canary":true}))
            } else {
                response(receipt())
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    let tokens = Arc::new(CountingToken::default());
    let first = client(&server, tokens.clone());
    let command = request();
    let prepared = prepare(&first, "writer", &command)
        .await
        .unwrap_or_else(|_| panic!("valid action preparation"));
    assert_eq!(mutations.load(Ordering::SeqCst), 0);
    let saved: Value = serde_json::from_slice(&prepared).unwrap();
    assert_eq!(saved["idempotency_key"], "durable-action-key");
    assert!(!String::from_utf8_lossy(&prepared).contains("synthetic-action-token"));
    match execute(&first, "writer", &command, &prepared).await {
        CallOutcome::Uncertain { code } => assert_eq!(code, "transport-uncertain"),
        _ => panic!("malformed success must preserve uncertainty"),
    }
    assert_eq!(mutations.load(Ordering::SeqCst), 1);
    drop(first);
    let restarted = client(&server, tokens);
    match execute(&restarted, "writer", &command, &prepared).await {
        CallOutcome::Success(value) => {
            assert_eq!(value, receipt());
            assert_eq!(
                contract(Operation::InvokeBregAction).check_output(&value),
                Ok(())
            );
        }
        _ => panic!("same original command must recover its receipt"),
    }
    let requests = server.received_requests().await.unwrap();
    let actions: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path() == "/tenant/base/v1/actions/update-item")
        .collect();
    assert_eq!(actions.len(), 2);
    assert_eq!(actions[0].body, actions[1].body);
    assert_eq!(
        actions[0].headers["idempotency-key"],
        actions[1].headers["idempotency-key"]
    );
    assert_eq!(actions[0].headers["idempotency-key"], "durable-action-key");
    assert_eq!(
        serde_json::from_slice::<Value>(&actions[0].body).unwrap(),
        json!({"input":{"targetId":RECORD, "label":"Original"},
            "preconditions":{"targetId":{"ifMatch":CONDITION}}})
    );
    let conditions: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path().ends_with("/target-conditions"))
        .collect();
    assert_eq!(conditions.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&conditions[0].body).unwrap(),
        json!({"input":{"targetId":RECORD}})
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.method == "GET")
            .count(),
        3
    );
}

#[tokio::test]
async fn changed_command_metadata_and_profile_never_send_a_mutation() {
    let server = MockServer::start().await;
    let current = authority(&server).await;
    let client = client(&server, Arc::new(CountingToken::default()));
    let original = request();
    let prepared = prepare(&client, "writer", &original)
        .await
        .unwrap_or_else(|_| panic!("valid preparation"));
    for changed in [
        json!({"input":{"targetId":RECORD, "label":"Changed"}}),
        json!({"input":{"targetId":APPLICATION, "label":"Original"}}),
    ] {
        let mut command = request();
        command.input = changed;
        refusal(
            execute(&client, "writer", &command, &prepared).await,
            "prepared-command-mismatch",
        );
    }
    let mut command = request();
    command.idempotency_key = Some("different-key".into());
    refusal(
        execute(&client, "writer", &command, &prepared).await,
        "prepared-command-mismatch",
    );
    for pointer in ["/revision", "/actions/0/revision"] {
        let mut changed = metadata();
        *changed.pointer_mut(pointer).unwrap() =
            json!("sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
        *current.lock().unwrap() = changed;
        refusal(
            execute(&client, "writer", &original, &prepared).await,
            if pointer == "/revision" {
                "prepared-command-mismatch"
            } else {
                "action-contract-changed"
            },
        );
    }
    let mut changed = metadata();
    changed["actions"][0]["access"]["selectedProfile"] = json!("another-profile");
    *current.lock().unwrap() = changed;
    refusal(
        execute(&client, "writer", &original, &prepared).await,
        "action-unavailable",
    );
    let requests = server.received_requests().await.unwrap();
    assert!(requests.iter().all(
        |request| request.method == "GET" || request.url.path().ends_with("/target-conditions")
    ));
}

/// Metadata of a later register that lists `earlier`, as (register, Action)
/// revisions with the newest first.
fn later_metadata(revisions: (&str, &str), earlier: &[(&str, &str)]) -> Value {
    let mut later = metadata();
    later["revision"] = json!(revisions.0);
    later["actions"][0]["revision"] = json!(revisions.1);
    later["actions"][0]["continuesFrom"] = earlier
        .iter()
        .map(|(registry, action)| json!({"registryRevision": registry, "revision": action}))
        .collect();
    later
}

fn revision(digit: &str) -> String {
    format!("sha256:{}", digit.repeat(64))
}

#[tokio::test]
async fn a_call_goes_on_over_a_listed_register_change_and_names_it() {
    let server = MockServer::start().await;
    let current = authority(&server).await;
    Mock::given(method("POST"))
        .and(path("/tenant/base/v1/actions/update-item"))
        .respond_with(response(receipt()))
        .expect(4)
        .mount(&server)
        .await;
    let (adapters, issuer) = action_adapters(&server).await;
    let command = request();
    let prepared = prepare_party_action(&adapters, &command, 1).await;
    let (second, third) = (
        (revision("2"), revision("c")),
        (revision("3"), revision("d")),
    );
    let attempt = |caller: AttemptCaller<'static>| {
        let (adapters, command, prepared) = (&adapters, &command, &prepared);
        async move {
            match adapters
                .ready_call(command, Some(prepared), false, caller)
                .await
            {
                Ok(mut ready) => {
                    let change = ready.take_register_change();
                    (ready.go().await, change)
                }
                Err(outcome) => (outcome, None),
            }
        }
    };
    let (outcome, change) = attempt(party_lease(1)).await;
    assert!(matches!(outcome, CallOutcome::Success(_)));
    assert_eq!(change, None, "the register did not change");

    // Two changes, and the command is older than both.
    *current.lock().unwrap() = later_metadata(
        (&third.0, &third.1),
        &[(&second.0, &second.1), (REVISION, FINGERPRINT)],
    );
    for caller in [party_lease(2), AttemptCaller::Service] {
        let (outcome, change) = attempt(caller).await;
        assert!(matches!(outcome, CallOutcome::Success(_)));
        assert_eq!(
            serde_json::to_value(change).unwrap(),
            json!({
                "reviewedActionRevision": FINGERPRINT,
                "currentActionRevision": third.1,
                "preparedRegistryRevision": REVISION,
                "currentRegistryRevision": third.0,
            })
        );
    }
    // A call whose change nobody took for the journal does not go.
    let outcome = adapters
        .call_attempt_as(&command, Some(&prepared), false, party_lease(3))
        .await;
    refusal(outcome, "prepared-command-mismatch");
    // Another part of the register changed, and the Action did not.
    *current.lock().unwrap() = later_metadata((&second.0, FINGERPRINT), &[(REVISION, FINGERPRINT)]);
    let (outcome, change) = attempt(party_lease(3)).await;
    assert!(matches!(outcome, CallOutcome::Success(_)));
    assert_eq!(change.unwrap().current_action_revision, FINGERPRINT);

    let requests = server.received_requests().await.unwrap();
    let bodies: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path() == "/tenant/base/v1/actions/update-item")
        .map(|request| &request.body)
        .collect();
    assert!(bodies.windows(2).all(|pair| pair[0] == pair[1]));

    // The list names the Action revision, but not the register of the command.
    *current.lock().unwrap() = later_metadata((&third.0, &third.1), &[(&second.0, FINGERPRINT)]);
    let (outcome, change) = attempt(party_lease(4)).await;
    refusal(outcome, "prepared-command-mismatch");
    assert_eq!(change, None, "nothing was sent");
    // The list ends before the contract of the package.
    *current.lock().unwrap() = later_metadata((&third.0, &third.1), &[(&second.0, &second.1)]);
    let (outcome, _) = attempt(party_lease(4)).await;
    refusal(outcome, "action-contract-changed");
    issuer.stop().await;
}

#[tokio::test]
async fn a_run_that_prepared_nothing_uses_the_action_that_continues_from_its_contract() {
    let server = MockServer::start().await;
    let current = authority(&server).await;
    let client = client(&server, Arc::new(CountingToken::default()));
    let (registry, action) = (revision("2"), revision("c"));
    let mut later = later_metadata((&registry, &action), &[(REVISION, FINGERPRINT)]);
    later["actions"][0]["execution"]["mode"] = json!("proposal");
    let mut start = later["actions"][0]["routes"]["invoke"].take();
    start["operationId"] = json!("actions.update-item.start");
    later["actions"][0]["routes"] = json!({"start": start});
    later["actions"][0]["conditionRoute"] = Value::Null;
    later["actions"][0]["requiredConditionKeys"] = json!([]);
    *current.lock().unwrap() = later;
    match prepare(&client, "writer", &request()).await {
        Err(outcome) => refusal(outcome, "action-contract-changed"),
        Ok(_) => panic!("another mode never continues"),
    }
    *current.lock().unwrap() = later_metadata((&registry, &action), &[(REVISION, FINGERPRINT)]);
    let prepared = prepare(&client, "writer", &request())
        .await
        .unwrap_or_else(|_| panic!("the listed contract prepares"));
    let saved: Value = serde_json::from_slice(&prepared).unwrap();
    assert_eq!(saved["binding"]["registry_revision"], registry);
    assert_eq!(saved["binding"]["action_revision"], action);
}

#[tokio::test]
async fn invalid_command_and_capsule_refuse_before_credentials_or_io() {
    let server = MockServer::start().await;
    let token = Arc::new(CountingToken::default());
    let client = client(&server, token.clone());
    let mut cases = Vec::new();
    let mut command = request();
    command.input["grant"] = json!({"id":APPLICATION, "expiresAt":1});
    cases.push(command);
    let mut command = request();
    command.idempotency_key = None;
    cases.push(command);
    let mut command = request();
    command.operation = Operation::ReadRecord;
    cases.push(command);
    for command in cases {
        match prepare(&client, "writer", &command).await {
            Err(outcome) => refusal(outcome, "invalid-command"),
            Ok(_) => panic!("invalid preparation must refuse"),
        }
    }
    refusal(
        execute(&client, "writer", &request(), b"invalid-capsule").await,
        "invalid-command",
    );
    assert_eq!(token.0.load(Ordering::SeqCst), 0);
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn invalid_action_inputs_refuse_before_fetching_conditions() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tenant/base/v1/registry"))
        .respond_with(response(metadata()))
        .expect(1)
        .mount(&server)
        .await;
    let client = client(&server, Arc::new(CountingToken::default()));
    let mut command = request();
    command.input["input"]["label"] = json!("Too long for declared action input");
    match prepare(&client, "writer", &command).await {
        Err(outcome) => refusal(outcome, "invalid-command"),
        Ok(_) => panic!("invalid action inputs must refuse"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn typed_action_refused_problem_exposes_only_its_bounded_code() {
    let server = MockServer::start().await;
    authority(&server).await;
    Mock::given(method("POST"))
        .and(path("/tenant/base/v1/actions/update-item"))
        .respond_with(
            ResponseTemplate::new(422)
                .insert_header("traceparent", TRACE)
                .insert_header("cache-control", "no-store")
                .set_body_raw(
                    json!({
                        "type":"https://id.registrystack.org/problems/registry-breg/action/refused",
                        "title":"Unprocessable Entity",
                        "status":422,
                        "code":"action.refused",
                        "detail":"Synthetic private label that must not cross the adapter.",
                        "traceId":"4bf92f3577b34da6a3ce929d0e0e4736",
                        "fieldPath":"/input/label",
                        "refusalCode":"label-not-eligible"
                    })
                    .to_string(),
                    "application/problem+json",
                ),
        )
        .expect(1)
        .mount(&server)
        .await;
    let client = client(&server, Arc::new(CountingToken::default()));
    let command = request();
    let prepared = prepare(&client, "writer", &command)
        .await
        .unwrap_or_else(|_| panic!("valid preparation"));
    let refusal = match execute(&client, "writer", &command, &prepared).await {
        CallOutcome::DeclaredRefusal(refusal) => refusal,
        _ => panic!("validated action refusal must keep its distinct class"),
    };
    assert_eq!(refusal.refusal_code(), "label-not-eligible");
    assert_eq!(
        serde_json::to_value(&refusal).unwrap(),
        json!({"refusalCode":"label-not-eligible"})
    );
    let debug = format!("{refusal:?}");
    assert!(!debug.contains("label-not-eligible"));
    assert!(!debug.contains("private label"));
    assert!(!debug.contains("/input/label"));
}

#[tokio::test]
async fn action_refused_shaped_problems_outside_the_typed_contract_stay_uncertain() {
    let server_error = json!({
        "type":"https://id.registrystack.org/problems/registry-breg/action/refused",
        "title":"Internal Server Error",
        "status":500,
        "code":"action.refused",
        "detail":"Synthetic private label that must not cross the adapter.",
        "traceId":"4bf92f3577b34da6a3ce929d0e0e4736",
        "refusalCode":"label-not-eligible"
    });
    let missing_refusal_code = json!({
        "type":"https://id.registrystack.org/problems/registry-breg/action/refused",
        "title":"Unprocessable Entity",
        "status":422,
        "code":"action.refused",
        "detail":"Synthetic private label that must not cross the adapter.",
        "traceId":"4bf92f3577b34da6a3ce929d0e0e4736"
    });
    for (status, body) in [(500, server_error), (422, missing_refusal_code)] {
        let server = MockServer::start().await;
        authority(&server).await;
        Mock::given(method("POST"))
            .and(path("/tenant/base/v1/actions/update-item"))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("traceparent", TRACE)
                    .insert_header("cache-control", "no-store")
                    .set_body_raw(body.to_string(), "application/problem+json"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = client(&server, Arc::new(CountingToken::default()));
        let command = request();
        let prepared = prepare(&client, "writer", &command)
            .await
            .unwrap_or_else(|_| panic!("valid preparation"));
        match execute(&client, "writer", &command, &prepared).await {
            CallOutcome::Uncertain { code } => assert_eq!(code, "transport-uncertain"),
            _ => panic!("a refusal the typed contract does not cover must stay uncertain"),
        }
    }
}

#[tokio::test]
async fn expired_receipt_and_known_rollbacks_remain_distinct_from_unknown_effects() {
    for code in [
        BRegProblemCode::IdempotencyExpired,
        BRegProblemCode::ActionHandlerFailed,
        BRegProblemCode::PreconditionFailed,
    ] {
        let server = MockServer::start().await;
        authority(&server).await;
        let title = match code {
            BRegProblemCode::IdempotencyExpired => "Gone",
            BRegProblemCode::ActionHandlerFailed => "Internal Server Error",
            BRegProblemCode::PreconditionFailed => "Precondition Failed",
            _ => unreachable!(),
        };
        Mock::given(method("POST"))
            .and(path("/tenant/base/v1/actions/update-item"))
            .respond_with(
                ResponseTemplate::new(code.status())
                    .insert_header("traceparent", TRACE)
                    .insert_header("cache-control", "no-store")
                    .set_body_raw(
                        json!({"type":format!("https://id.registrystack.org/problems/registry-breg/{}",
                            code.code().replace('.', "/")),
                            "title":title, "status":code.status(), "code":code.code(),
                            "detail":code.detail(), "traceId":"4bf92f3577b34da6a3ce929d0e0e4736"})
                            .to_string(),
                        "application/problem+json",
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = client(&server, Arc::new(CountingToken::default()));
        let command = request();
        let prepared = prepare(&client, "writer", &command)
            .await
            .unwrap_or_else(|_| panic!("valid preparation"));
        let result = execute(&client, "writer", &command, &prepared).await;
        if code == BRegProblemCode::IdempotencyExpired {
            assert!(matches!(result, CallOutcome::ReceiptExpired));
        } else {
            refusal(result, "product-refused");
        }
    }
}

async fn action_adapters(server: &MockServer) -> (HttpAdapters, TestAuthorizationServer) {
    let issuer = support::issuer().await;
    let root = tempfile::tempdir().unwrap();
    let mut config = support::config(root.path(), &issuer, &server.uri(), &server.uri());
    let registry_coordinator::runtime::ConnectionConfig::Breg(connection) =
        config.connections.get_mut("applications").unwrap()
    else {
        panic!("BReg connection")
    };
    connection.base_url = format!("{}/tenant/base/", server.uri()).parse().unwrap();
    connection.profile = "writer".into();
    connection.authorization.scopes = vec!["applications:act".into()];
    (HttpAdapters::new(&config).unwrap(), issuer)
}

const PARTY: &str = "feabcdef-1234-4567-89ab-cdef1234abcd";
const RUN: &str = "00000000-0000-4000-8000-0000000000b2";

fn party_lease(number: i16) -> AttemptCaller<'static> {
    AttemptCaller::Party {
        party: PARTY.parse().unwrap(),
        subject: "verified-subject",
        run_id: RUN.parse().unwrap(),
        step: "apply-change",
        number,
    }
}

fn assert_party_headers(request: &wiremock::Request, attempt: Option<&str>) {
    for (name, expected) in [
        ("registry-acting-for", attempt.map(|_| PARTY)),
        (
            "registry-acting-for-actor",
            attempt.map(|_| "verified-subject"),
        ),
        ("registry-run-id", attempt.map(|_| RUN)),
        ("registry-run-step", attempt.map(|_| "apply-change")),
        ("registry-run-attempt", attempt),
    ] {
        let values = request
            .headers
            .get_all(name)
            .iter()
            .map(|value| value.as_bytes());
        assert!(
            values.eq(expected.map(str::as_bytes)),
            "unexpected {name} on {}",
            request.url.path()
        );
    }
}

async fn prepare_party_action(
    adapters: &HttpAdapters,
    command: &CallRequest,
    number: i16,
) -> Vec<u8> {
    match adapters.prepare_as(command, party_lease(number)).await {
        Ok(Some(prepared)) => prepared,
        Err(CallOutcome::Refused { code }) => panic!("party action preparation refused: {code}"),
        _ => panic!("expected prepared party action"),
    }
}

#[tokio::test]
async fn preparation_reports_the_step_and_attempt_of_its_lease() {
    let server = MockServer::start().await;
    authority(&server).await;
    let (adapters, issuer) = action_adapters(&server).await;
    // Preparation can be retried before the command is frozen.
    prepare_party_action(&adapters, &request(), 3).await;
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_party_headers(&requests[0], None);
    let conditions = &requests[1];
    assert_eq!(
        conditions.url.path(),
        "/tenant/base/v1/actions/update-item/target-conditions"
    );
    assert!(!conditions.headers.contains_key("idempotency-key"));
    assert_party_headers(conditions, Some("3"));
    issuer.stop().await;
}

#[tokio::test]
async fn metadata_reads_of_a_party_step_carry_no_statement_and_no_run_header() {
    let server = MockServer::start().await;
    authority(&server).await;
    // An unreadable receipt leaves the frozen command for another lease.
    Mock::given(method("POST"))
        .and(path("/tenant/base/v1/actions/update-item"))
        .respond_with(response(json!({})))
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tenant/base/v1/actions/update-item"))
        .respond_with(response(receipt()))
        .mount(&server)
        .await;
    let (adapters, issuer) = action_adapters(&server).await;
    let command = request();
    let prepared = prepare_party_action(&adapters, &command, 1).await;
    match adapters
        .call_attempt_as(&command, Some(&prepared), false, party_lease(1))
        .await
    {
        CallOutcome::Uncertain { code } => assert_eq!(code, "transport-uncertain"),
        CallOutcome::Refused { code } => panic!("party invocation refused: {code}"),
        _ => panic!("expected uncertainty after the unreadable receipt"),
    }
    match adapters
        .call_attempt_as(&command, Some(&prepared), true, party_lease(2))
        .await
    {
        CallOutcome::Success(value) => assert_eq!(value, receipt()),
        CallOutcome::Refused { code } => panic!("party retry refused: {code}"),
        _ => panic!("expected the original receipt on retry"),
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 6);
    for metadata in requests.iter().step_by(2) {
        assert_eq!(metadata.url.path(), "/tenant/base/v1/registry");
        assert_party_headers(metadata, None);
    }
    assert_party_headers(&requests[1], Some("1"));
    for (invoke, attempt) in [(&requests[3], "1"), (&requests[5], "2")] {
        assert_eq!(invoke.url.path(), "/tenant/base/v1/actions/update-item");
        assert_eq!(invoke.headers["idempotency-key"], "durable-action-key");
        assert_party_headers(invoke, Some(attempt));
    }
    assert_eq!(requests[3].body, requests[5].body);
    issuer.stop().await;
}

fn forbidden_problem(code: &str, detail: &str) -> ResponseTemplate {
    problem_answer(403, "Forbidden", code, detail)
}

fn problem_answer(status: u16, title: &str, code: &str, detail: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("traceparent", TRACE)
        .insert_header("cache-control", "no-store")
        .set_body_raw(
            json!({
                "type":format!("https://id.registrystack.org/problems/registry-breg/{}", code.replace('.', "/")),
                "title":title, "status":status, "code":code,
                "detail":detail, "traceId":"4bf92f3577b34da6a3ce929d0e0e4736"
            }).to_string(),
            "application/problem+json",
        )
}

async fn assert_forbidden_action_metadata(answer: ResponseTemplate) {
    let server = MockServer::start().await;
    authority(&server).await;
    let (adapters, issuer) = action_adapters(&server).await;
    let command = request();
    let prepared = prepare_party_action(&adapters, &command, 1).await;
    Mock::given(method("GET"))
        .and(path("/tenant/base/v1/registry"))
        .respond_with(answer)
        .with_priority(1)
        .mount(&server)
        .await;
    let preparation = adapters.prepare_as(&command, party_lease(2)).await;
    let execution = adapters
        .call_attempt_as(&command, Some(&prepared), true, party_lease(2))
        .await;
    let requests = server.received_requests().await.unwrap();
    issuer.stop().await;
    assert_eq!(requests.len(), 4);
    for metadata in &requests[2..] {
        assert_eq!(metadata.method, "GET");
        assert_eq!(metadata.url.path(), "/tenant/base/v1/registry");
        assert_party_headers(metadata, None);
    }
    match preparation {
        Err(outcome) => refusal(outcome, "product-forbidden"),
        Ok(_) => panic!("forbidden metadata cannot prepare an action"),
    }
    refusal(execution, "product-forbidden");
}

#[tokio::test]
async fn a_forbidden_metadata_read_on_a_party_step_is_product_forbidden() {
    // Even this typed refusal concerns the service when it reads metadata.
    let code = BRegProblemCode::ActingForNotHeld;
    assert_forbidden_action_metadata(forbidden_problem(code.code(), code.detail())).await;
}

#[tokio::test]
async fn bare_metadata_403_on_a_party_action_is_product_forbidden() {
    assert_forbidden_action_metadata(ResponseTemplate::new(403)).await;
}

#[tokio::test]
async fn unrecognized_metadata_problem_403_on_a_party_action_is_product_forbidden() {
    assert_forbidden_action_metadata(forbidden_problem("future.refused", "Future refusal")).await;
}

#[tokio::test]
async fn lookup_uses_the_frozen_action_without_refreshing_target_conditions_or_invoking() {
    let server = MockServer::start().await;
    authority(&server).await;
    let (adapters, issuer) = action_adapters(&server).await;
    let command = request();
    let prepared = adapters.prepare(&command).await.ok().flatten().unwrap();
    let saved: Value = serde_json::from_slice(&prepared).unwrap();
    let original: Value = serde_json::from_str(saved["body"].as_str().unwrap()).unwrap();
    Mock::given(method("POST"))
        .and(path("/tenant/base/v1/actions/update-item"))
        .and(wiremock::matchers::header(
            "idempotency-key",
            "durable-action-key",
        ))
        .and(wiremock::matchers::body_json(
            json!({"lookupReceipt":original}),
        ))
        .respond_with(response(receipt()))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        matches!(adapters.reviewed_action_receipt(&command,&prepared).await,
        ReconciliationOutcome::Confirmed(value) if value==receipt())
    );
    assert!(matches!(
        adapters.reviewed_action_receipt(&command, b"damaged").await,
        ReconciliationOutcome::Unresolved { .. }
    ));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.method.as_str() == "POST")
            .count(),
        2,
        "one preparation and one lookup"
    );
    issuer.stop().await;
}

fn unresolved_code(outcome: ReconciliationOutcome) -> String {
    match outcome {
        ReconciliationOutcome::Unresolved { code } => code,
        ReconciliationOutcome::Confirmed(_) => panic!("no receipt was returned"),
    }
}

#[tokio::test]
async fn only_the_register_itself_says_that_it_cannot_match_a_receipt() {
    use BRegProblemCode::{
        IdempotencyConflict, IdempotencyExpired, MutationConflict, ProfileNotAuthorized,
        ServiceUnavailable,
    };
    let typed = |code: BRegProblemCode, title: &str| {
        problem_answer(code.status(), title, code.code(), code.detail())
    };
    for (answer, expected) in [
        (typed(MutationConflict, "Conflict"), "receipt-unresolved"),
        (typed(IdempotencyConflict, "Conflict"), "receipt-unresolved"),
        (typed(IdempotencyExpired, "Gone"), "receipt-unresolved"),
        (
            typed(ServiceUnavailable, "Service Unavailable"),
            "observation-unavailable",
        ),
        (ResponseTemplate::new(502), "observation-unavailable"),
        (
            typed(ProfileNotAuthorized, "Forbidden"),
            "observation-refused",
        ),
        (response(json!({"unexpected": true})), "observation-refused"),
    ] {
        let server = MockServer::start().await;
        authority(&server).await;
        let (adapters, issuer) = action_adapters(&server).await;
        let command = request();
        let prepared = adapters.prepare(&command).await.ok().flatten().unwrap();
        Mock::given(method("POST"))
            .and(path("/tenant/base/v1/actions/update-item"))
            .respond_with(answer)
            .expect(1)
            .mount(&server)
            .await;
        let outcome = adapters.reviewed_action_receipt(&command, &prepared).await;
        assert_eq!(unresolved_code(outcome), expected);
        issuer.stop().await;
    }
}

#[tokio::test]
async fn a_receipt_check_during_an_outage_of_the_register_is_not_an_answer_about_the_receipt() {
    let server = MockServer::start().await;
    authority(&server).await;
    let (adapters, issuer) = action_adapters(&server).await;
    let command = request();
    let prepared = adapters.prepare(&command).await.ok().flatten().unwrap();
    assert_eq!(
        unresolved_code(adapters.reviewed_action_receipt(&command, b"damaged").await),
        "invalid-command"
    );
    let prepared_calls = server.received_requests().await.unwrap().len();
    Mock::given(method("GET"))
        .and(path("/tenant/base/v1/registry"))
        .respond_with(ResponseTemplate::new(503))
        .with_priority(1)
        .mount(&server)
        .await;
    assert_eq!(
        unresolved_code(adapters.reviewed_action_receipt(&command, &prepared).await),
        "observation-unavailable"
    );
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests[prepared_calls..]
            .iter()
            .all(|request| request.method.as_str() == "GET"),
        "an outage sends nothing to the action"
    );
    issuer.stop().await;
}

#[tokio::test]
async fn configured_adapter_requires_preparation_and_never_reconciles_by_sending_a_mutation() {
    let server = MockServer::start().await;
    authority(&server).await;
    Mock::given(method("POST"))
        .and(path("/tenant/base/v1/actions/update-item"))
        .respond_with(response(receipt()))
        .expect(1)
        .mount(&server)
        .await;
    let (adapters, issuer) = action_adapters(&server).await;
    let command = request();
    assert!(matches!(
        adapters.call(&command).await,
        CallOutcome::Refused { .. }
    ));
    assert!(server.received_requests().await.unwrap().is_empty());
    let prepared = adapters
        .prepare(&command)
        .await
        .unwrap_or_else(|_| panic!("configured action preparation"))
        .expect("BReg action evidence is required");
    match adapters.call_prepared(&command, Some(&prepared)).await {
        CallOutcome::Success(value) => assert_eq!(value, receipt()),
        _ => panic!("prepared action must reach its canonical client"),
    }
    let requests = server.received_requests().await.unwrap();
    for request in &requests {
        assert_party_headers(request, None);
    }
    let count = requests.len();
    assert!(matches!(
        adapters.reconcile(&command, Some(&receipt())).await,
        ReconciliationOutcome::Unresolved { .. }
    ));
    assert_eq!(server.received_requests().await.unwrap().len(), count);
    issuer.stop().await;
}

fn bounded_client(server: &MockServer, token: Arc<CountingToken>) -> BaseRegistryClient {
    BaseRegistryClient::new(
        BaseRegistryClientConfig::new_without_peer_policy(
            format!("{}/tenant/base/", server.uri()).parse().unwrap(),
        )
        .with_token_provider(token)
        .with_maximum_response_bytes(65_536)
        .with_maximum_mutation_retries(0),
    )
    .unwrap()
}

fn expanded_metadata() -> Value {
    let mut document = metadata();
    document["additionalDescriptions"] = json!(["m".repeat(40_000), "n".repeat(40_000)]);
    assert!(serde_json::to_vec(&document).unwrap().len() > 65_536);
    document
}

#[tokio::test]
async fn metadata_has_a_separate_finite_budget_without_changing_frozen_action_authority() {
    let server = MockServer::start().await;
    let current = authority(&server).await;
    *current.lock().unwrap() = expanded_metadata();
    Mock::given(method("POST"))
        .and(path("/tenant/base/v1/actions/update-item"))
        .and(query_param("accessProfile", "writer"))
        .respond_with(response(receipt()))
        .expect(1)
        .mount(&server)
        .await;
    let tokens = Arc::new(CountingToken::default());
    let client = bounded_client(&server, tokens.clone());
    let command = request();
    let prepared = prepare(&client, "writer", &command)
        .await
        .unwrap_or_else(|_| panic!("valid metadata above the business-response bound prepares"));
    let saved = prepared.clone();
    match execute(&client, "writer", &command, &prepared).await {
        CallOutcome::Success(value) => assert_eq!(value, receipt()),
        _ => panic!("the same source-bound Action executes with the business response limit"),
    }
    assert_eq!(prepared, saved);
    assert_eq!(tokens.0.load(Ordering::SeqCst), 4);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 4);
    for request in &requests {
        assert_eq!(
            request.headers["authorization"],
            "Bearer synthetic-action-token"
        );
        assert!(request
            .url
            .query_pairs()
            .any(|(key, value)| key == "accessProfile" && value == "writer"));
    }
    let sent = requests.last().unwrap();
    assert_eq!(sent.headers["idempotency-key"], "durable-action-key");
    assert_eq!(
        serde_json::from_slice::<Value>(&sent.body).unwrap(),
        json!({
            "input":{"targetId":RECORD,"label":"Original"},
            "preconditions":{"targetId":{"ifMatch":CONDITION}}
        })
    );
    assert_eq!(
        command.operation_contract.unwrap().action_revision,
        FINGERPRINT
    );
}

#[tokio::test]
async fn metadata_above_the_native_metadata_ceiling_is_a_terminal_preparation_refusal() {
    let server = MockServer::start().await;
    let mut document = metadata();
    document["additionalDescriptions"] = json!(vec!["m".repeat(65_536); 129]);
    assert!(
        serde_json::to_vec(&document).unwrap().len()
            > registry_breg_client::MAX_BREG_METADATA_BYTES
    );
    Mock::given(method("GET"))
        .and(path("/tenant/base/v1/registry"))
        .respond_with(response(document))
        .expect(1)
        .mount(&server)
        .await;
    let client = bounded_client(&server, Arc::new(CountingToken::default()));
    match prepare(&client, "writer", &request()).await {
        Err(outcome) => refusal(outcome, "invalid-response"),
        Ok(_) => panic!("overlarge metadata cannot prepare an Action"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn metadata_budget_never_widens_target_condition_response_bodies() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tenant/base/v1/registry"))
        .respond_with(response(expanded_metadata()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/tenant/base/v1/actions/update-item/target-conditions",
        ))
        .respond_with(response(json!({"oversized-condition": "x".repeat(65_536)})))
        .mount(&server)
        .await;
    let client = bounded_client(&server, Arc::new(CountingToken::default()));
    match prepare(&client, "writer", &request()).await {
        Err(outcome) => refusal(outcome, "invalid-response"),
        Ok(_) => panic!("business responses retain the 64 KiB limit"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn overlarge_mutation_responses_remain_uncertain_after_dispatch() {
    let server = MockServer::start().await;
    authority(&server).await;
    Mock::given(method("POST"))
        .and(path("/tenant/base/v1/actions/update-item"))
        .respond_with(response(json!({"oversized-result": "x".repeat(65_536)})))
        .expect(1)
        .mount(&server)
        .await;
    let client = bounded_client(&server, Arc::new(CountingToken::default()));
    let command = request();
    let prepared = prepare(&client, "writer", &command)
        .await
        .unwrap_or_else(|_| panic!("valid preparation"));
    match execute(&client, "writer", &command, &prepared).await {
        CallOutcome::Uncertain { code } => assert_eq!(code, "transport-uncertain"),
        _ => panic!("an oversized mutation answer cannot prove no effect"),
    }
}
