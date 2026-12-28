// SPDX-License-Identifier: Apache-2.0

//! A prepared action is bound to the Registry revision it was prepared under.
//! A registry that serves a different revision with an unchanged action
//! revision still refuses the saved command, so a stale command is never
//! replayed against changed registry configuration. A caller that lets the
//! current register decide may recover it when that register lists the saved
//! one.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use axum::routing::any;
use axum::Router;
use registry_breg_client::{
    BRegActionAvailabilityRequest, BRegActionError, BRegActionInvocationRequest,
    BRegActionTargetConditionsRequest, BRegIdempotencyKey, BRegPreparedAction, BRegProtocolFailure,
    BaseRegistryClient, BaseRegistryClientConfig, BaseRegistryClientError,
};
use registry_platform_httputil::client::{BearerToken, TokenError, TokenProvider};
use serde_json::{json, Map, Value};
use tokio::net::TcpListener;
use url::Url;

const REVISION_A: &str = "sha256:00000000000000000000000000000000000000000000000000000000000000aa";
const REVISION_B: &str = "sha256:00000000000000000000000000000000000000000000000000000000000000ab";
const ACTION_REVISION: &str =
    "sha256:00000000000000000000000000000000000000000000000000000000000000bb";
const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

fn action_metadata(registry_revision: &str) -> Value {
    json!({
        "id": "fixture-registry", "version": "1", "revision": registry_revision,
        "metadataVersion": "2", "recordTypes": [], "operations": [],
        "actions": [{
            "id": "incorporate-company", "apiName": "incorporateCompany",
            "revision": ACTION_REVISION,
            "display": {}, "execution": {"mode": "immediate"},
            "route": "/v1/actions/incorporate-company", "conditionRoute": null,
            "inputMode": "fixed", "maximumInputStringBytes": null,
            "inputs": [{"id": "reference", "apiName": "reference", "required": true,
                "nullable": false, "classification": "internal",
                "schema": {"type": "string", "minLength": 1, "maxLength": 40},
                "fieldType": {"type": "string", "minimumLength": 1, "maximumLength": 40}}],
            "referenceInputs": [], "requiredConditionKeys": [],
            "resultEffects": [
                {"effect": "record-incorporation", "recordType": "incorporation", "operation": "create"}],
            "access": {"selectedProfile": "preparer"},
            "routes": {
                "invoke": {"method": "POST", "path": "/v1/actions/incorporate-company",
                    "operationId": "actions.incorporate-company.invoke", "requiresIdempotencyKey": true,
                    "inputSchema": "action-incorporate-company-invoke-input",
                    "responseSchema": "action-incorporate-company-invoke-response"},
                "targetConditions": null},
            "bounds": {"maximumTargets": 4, "maximumFieldMutations": 8, "maximumSnapshotBytes": 1024}
        }]
    })
}

#[derive(Debug)]
struct StaticToken(AtomicUsize);

#[async_trait]
impl TokenProvider for StaticToken {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        BearerToken::new("recovery-test-token")
    }
}

#[derive(Clone)]
struct MockState {
    responses: Arc<Mutex<VecDeque<String>>>,
    served: Arc<AtomicUsize>,
}

async fn handler(State(state): State<MockState>, request: Request<Body>) -> Response<Body> {
    state.served.fetch_add(1, Ordering::SeqCst);
    let body = state
        .responses
        .lock()
        .expect("response queue lock")
        .pop_front()
        .expect("a queued response");
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert("content-type", "application/json".parse().expect("header"));
    if request.method() == axum::http::Method::POST {
        response
            .headers_mut()
            .insert("cache-control", "no-store".parse().expect("header"));
        response
            .headers_mut()
            .insert("vary", "authorization, accept".parse().expect("header"));
    }
    response
        .headers_mut()
        .insert("traceparent", TRACEPARENT.parse().expect("header"));
    response
}

#[tokio::test]
async fn caller_metadata_vocabulary_codes_prepare_and_recover_exactly() {
    let mut metadata = action_metadata(REVISION_A);
    metadata["actions"][0]["inputs"][0]["fieldType"] = json!({
        "type": "vocabulary-code", "vocabulary": "report-type",
        "values": ["A-report", "B-report", "C-report"]
    });
    metadata["actions"][0]["inputs"][0]["schema"] = json!({
        "type": "string", "enum": ["A-report", "B-report", "C-report"]
    });
    let served = Arc::new(AtomicUsize::new(0));
    let state = MockState {
        responses: Arc::new(Mutex::new(VecDeque::from([metadata.to_string()]))),
        served: served.clone(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(any(handler)).with_state(state),
        )
        .await
        .unwrap();
    });
    let tokens = Arc::new(StaticToken(AtomicUsize::new(0)));
    let client = BaseRegistryClient::new(
        BaseRegistryClientConfig::new_without_peer_policy(
            Url::parse(&format!("http://{address}/tenant/base")).unwrap(),
        )
        .with_token_provider(tokens.clone()),
    )
    .unwrap();
    let metadata = client
        .registry_contract(Some("preparer"))
        .await
        .unwrap()
        .value;
    assert!(metadata
        .select_action("incorporate-company", "other-profile")
        .is_err());
    let action = metadata
        .select_action("incorporate-company", "preparer")
        .unwrap();
    let key = BRegIdempotencyKey::parse("report-1").unwrap();
    for code in ["A-report", "B-report", "C-report"] {
        let inputs = Map::from_iter([("reference".to_owned(), json!(code))]);
        let request = BRegActionInvocationRequest::new(&action, inputs.clone(), None).unwrap();
        let prepared = client.prepare_action(&action, &request, &key).unwrap();
        let saved: Value = serde_json::from_slice(prepared.as_bytes()).unwrap();
        let body: Value = serde_json::from_str(saved["body"].as_str().unwrap()).unwrap();
        assert_eq!(body["input"]["reference"], code);
        let recovered = client
            .recover_action(&action, &prepared, &inputs, &key)
            .unwrap();
        assert_eq!(
            client
                .prepare_action(&action, &recovered, &key)
                .unwrap()
                .as_bytes(),
            prepared.as_bytes()
        );
    }
    assert!(BRegActionInvocationRequest::new(
        &action,
        Map::from_iter([("reference".to_owned(), json!("a-report"))]),
        None,
    )
    .is_err());
    assert_eq!(served.load(Ordering::SeqCst), 1);
    assert_eq!(tokens.0.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn saved_command_refuses_after_registry_revision_change() {
    let served = Arc::new(AtomicUsize::new(0));
    let state = MockState {
        responses: Arc::new(Mutex::new(VecDeque::from([
            action_metadata(REVISION_A).to_string(),
            action_metadata(REVISION_B).to_string(),
        ]))),
        served: served.clone(),
    };
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock registry");
    let address = listener.local_addr().expect("mock address");
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(any(handler)).with_state(state),
        )
        .await
        .expect("serve mock registry");
    });
    let config = BaseRegistryClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/tenant/base")).expect("base URL"),
    )
    .with_token_provider(Arc::new(StaticToken(AtomicUsize::new(0))));
    let client = BaseRegistryClient::new(config).expect("client");

    let under_a = client
        .registry_contract(Some("preparer"))
        .await
        .expect("metadata under revision A")
        .value;
    let under_b = client
        .registry_contract(Some("preparer"))
        .await
        .expect("metadata under revision B")
        .value;
    assert_eq!(under_a.registry_revision(), REVISION_A);
    assert_eq!(under_b.registry_revision(), REVISION_B);
    let action_a = under_a
        .select_action("incorporate-company", "preparer")
        .expect("action under A");
    let action_b = under_b
        .select_action("incorporate-company", "preparer")
        .expect("action under B");
    assert_eq!(
        action_a.definition_revision(),
        action_b.definition_revision(),
        "only the Registry revision differs"
    );

    let inputs: Map<String, Value> =
        Map::from_iter([("reference".to_owned(), json!("APP-2026-0042"))]);
    let key = BRegIdempotencyKey::parse("incorporate-1").expect("key");
    let request =
        BRegActionInvocationRequest::new(&action_a, inputs.clone(), None).expect("request");
    let prepared = client
        .prepare_action(&action_a, &request, &key)
        .expect("prepared under A");
    let saved = prepared.as_bytes().to_vec();

    // Control: the same Registry revision recovers the identical command.
    let recovered = client
        .recover_action(&action_a, &prepared, &inputs, &key)
        .expect("recovery under the revision it was prepared under");
    assert_eq!(recovered.body_len(), request.body_len());

    let refusal = client
        .recover_action(&action_b, &prepared, &inputs, &key)
        .expect_err("a changed Registry revision refuses the saved command");
    assert!(
        matches!(refusal, BaseRegistryClientError::InvalidRequest { .. }),
        "{refusal}"
    );
    assert_eq!(
        prepared.as_bytes(),
        saved.as_slice(),
        "the saved command is unchanged"
    );
    assert_eq!(
        served.load(Ordering::SeqCst),
        2,
        "prepare and recover perform no exchange"
    );
}

#[tokio::test]
async fn recover_action_refuses_a_listed_older_revision() {
    let other_revision = ACTION_REVISION.replace("bb", "bc");
    let under_b = |continues_from: Value| {
        let mut metadata = action_metadata(REVISION_B);
        metadata["actions"][0]["revision"] = json!(other_revision);
        metadata["actions"][0]["continuesFrom"] = continues_from;
        metadata
    };
    let listed = under_b(json!([{"registryRevision": REVISION_A, "revision": ACTION_REVISION}]));
    let mut moved = listed.clone();
    let action = &mut moved["actions"][0];
    action["id"] = json!("register-company");
    action["route"] = json!("/v1/actions/register-company");
    action["routes"]["invoke"] = json!({
        "method": "POST", "path": "/v1/actions/register-company",
        "operationId": "actions.register-company.invoke", "requiresIdempotencyKey": true,
        "inputSchema": "action-register-company-invoke-input",
        "responseSchema": "action-register-company-invoke-response"
    });
    let receipt = json!({
        "action": "incorporate-company",
        "applicationId": "00000000-0000-4000-8000-000000000010",
        "results": {"record-incorporation": {"recordType": "incorporation",
            "recordId": "00000000-0000-4000-8000-000000000001", "revision": 4}}
    });
    let replies = [
        action_metadata(REVISION_A),
        listed,
        under_b(json!([])),
        under_b(json!([{"registryRevision": REVISION_A, "revision": other_revision}])),
        moved,
        receipt.clone(),
        receipt,
    ];
    let state = MockState {
        responses: Arc::new(Mutex::new(
            replies.iter().map(|reply| reply.to_string()).collect(),
        )),
        served: Arc::new(AtomicUsize::new(0)),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .fallback(any(handler))
        .with_state(state.clone());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client_at = |path: &str| {
        BaseRegistryClient::new(
            BaseRegistryClientConfig::new_without_peer_policy(
                Url::parse(&format!("http://{address}/{path}")).unwrap(),
            )
            .with_token_provider(Arc::new(StaticToken(AtomicUsize::new(0)))),
        )
        .unwrap()
    };
    let client = client_at("tenant/base");
    let mut actions = Vec::new();
    for id in [
        "incorporate-company",
        "incorporate-company",
        "incorporate-company",
        "incorporate-company",
        "register-company",
    ] {
        let metadata = client.registry_contract(Some("preparer")).await.unwrap();
        actions.push(metadata.value.select_action(id, "preparer").unwrap());
    }
    let [prepared_under, listed, unlisted, another_revision, another_action] = &actions[..] else {
        panic!("one action per metadata reply");
    };

    let inputs = Map::from_iter([("reference".to_owned(), json!("APP-2026-0042"))]);
    let key = BRegIdempotencyKey::parse("incorporate-1").unwrap();
    let request = BRegActionInvocationRequest::new(prepared_under, inputs.clone(), None).unwrap();
    let prepared = client
        .prepare_action(prepared_under, &request, &key)
        .unwrap();

    assert!(client
        .recover_action(listed, &prepared, &inputs, &key)
        .is_err());
    let recovered = client
        .recover_continued_action(listed, &prepared, &inputs, &key)
        .expect("the current register continues from the saved one");
    assert_eq!(recovered.body_len(), request.body_len());
    assert_eq!(
        recovered.prepared_under(),
        listed.continues_from().first(),
        "the command names the register it comes from"
    );
    let current = client
        .recover_continued_action(prepared_under, &prepared, &inputs, &key)
        .expect("the register of the saved command is still current");
    assert_eq!(current.prepared_under(), None);
    for (name, action) in [
        ("no list", unlisted),
        ("another Action revision", another_revision),
        ("another Action", another_action),
    ] {
        assert!(
            client
                .recover_continued_action(action, &prepared, &inputs, &key)
                .is_err(),
            "{name}"
        );
    }
    assert!(client_at("other/base")
        .recover_continued_action(listed, &prepared, &inputs, &key)
        .is_err());
    let other_key = BRegIdempotencyKey::parse("incorporate-2").unwrap();
    assert!(client
        .recover_continued_action(listed, &prepared, &inputs, &other_key)
        .is_err());
    let other_inputs = Map::from_iter([("reference".to_owned(), json!("APP-2026-0043"))]);
    assert!(client
        .recover_continued_action(listed, &prepared, &other_inputs, &key)
        .is_err());

    client
        .invoke_action(listed, &recovered, &key)
        .await
        .expect("the recovered command is sent under the current register");
    client
        .lookup_action_receipt(listed, &prepared, &inputs, &key)
        .await
        .expect("a lookup writes nothing and reads the held receipt");
    assert!(client
        .lookup_action_receipt(unlisted, &prepared, &inputs, &key)
        .await
        .is_err());
    assert_eq!(state.served.load(Ordering::SeqCst), 7);
    server.abort();
}

#[tokio::test]
async fn action_responses_admit_additions_with_exact_bindings() {
    let mut metadata = action_metadata(REVISION_A);
    let action = &mut metadata["actions"][0];
    action["inputs"][0]["schema"] = json!({"type":"string","format":"uuid"});
    action["inputs"][0]["fieldType"] =
        json!({"type":"reference","target":"incorporation","onDelete":"restrict"});
    action["referenceInputs"] =
        json!([{"input":"reference","apiName":"reference","targetRecordType":"incorporation"}]);
    action["requiredConditionKeys"] = json!(["reference"]);
    for route in ["target-conditions", "availability"] {
        let path = format!("/v1/actions/incorporate-company/{route}");
        let key = if route == "availability" {
            "availability"
        } else {
            action["conditionRoute"] = json!(path);
            "targetConditions"
        };
        action["routes"][key] = json!({
            "method": "POST", "path": path,
            "operationId": format!("actions.incorporate-company.{route}"),
            "requiresIdempotencyKey": false,
            "inputSchema": format!("action-incorporate-company-{route}-input"),
            "responseSchema": format!("action-incorporate-company-{route}-response")
        });
    }

    let invalid_availability = [
        r#"{"availability":{"available":true,"checked":["authority"],"notChecked":{}}}"#,
        r#"{"availability":{"available":true,"observedRevision":3,"reason":"not-disclosed","checked":["authority"],"notChecked":{}}}"#,
        r#"{"availability":{"available":true,"observedRevision":3,"checked":["authority"],"notChecked":{},"extra":{"x":1,"x":2}}}"#,
        r#"{"availability":{"available":true,"observedRevision":3,"checked":["authority"]}}"#,
        r#"{"availability":{"available":true,"observedRevision":3,"notChecked":{}}}"#,
    ];
    let invalid_conditions = [
        r#"{"preconditions":{"reference":{"extra":true}}}"#,
        r#"{"preconditions":{"reference":{"ifMatch":"W/\"r3\""}}}"#,
        r#"{"preconditions":{"reference":{"ifMatch":"\"r3\""},"extra":{"ifMatch":"\"r3\""}}}"#,
        r#"{"preconditions":{"reference":{"ifMatch":"\"r3\"","ifMatch":"\"r3\""}}}"#,
    ];
    let invalid_receipts = [
        r#"{"action":"incorporate-company","applicationId":"00000000-0000-4000-8000-000000000010","results":{"record-incorporation":{"recordType":"incorporation","recordId":"00000000-0000-4000-8000-000000000001"}}}"#,
        r#"{"action":"incorporate-company","applicationId":"00000000-0000-4000-8000-000000000010","results":{"record-incorporation":{"recordType":"other","recordId":"00000000-0000-4000-8000-000000000001","revision":4}}}"#,
        r#"{"action":"incorporate-company","applicationId":"00000000-0000-4000-8000-000000000010","results":{"extra":{"recordType":"incorporation","recordId":"00000000-0000-4000-8000-000000000001","revision":4}}}"#,
        r#"{"action":"incorporate-company","applicationId":"00000000-0000-4000-8000-000000000010","results":{"record-incorporation":{"recordType":"incorporation","recordId":"00000000-0000-4000-8000-000000000001","revision":4,"revision":4}}}"#,
    ];
    let availability = r#"{"availability":{"available":true,"observedRevision":3,"checked":["authority"],"notChecked":{},"extra":true},"extra":{}}"#;
    let conditions =
        r#"{"preconditions":{"reference":{"ifMatch":"\"r3\"","extra":true}},"extra":{}}"#;
    let receipt = r#"{"action":"incorporate-company","applicationId":"00000000-0000-4000-8000-000000000010","results":{"record-incorporation":{"recordType":"incorporation","recordId":"00000000-0000-4000-8000-000000000001","revision":4,"extra":true}},"extra":{}}"#;
    let responses = [
        metadata.to_string(),
        metadata.to_string().replace(REVISION_A, REVISION_B),
    ]
    .into_iter()
    .chain(
        invalid_availability
            .into_iter()
            .chain([availability])
            .chain(invalid_conditions)
            .chain([conditions])
            .chain(invalid_receipts)
            .chain([receipt])
            .map(str::to_owned),
    )
    .collect();
    let state = MockState {
        responses: Arc::new(Mutex::new(responses)),
        served: Arc::new(AtomicUsize::new(0)),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .fallback(any(handler))
        .with_state(state.clone());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = BaseRegistryClient::new(
        BaseRegistryClientConfig::new_without_peer_policy(
            format!("http://{address}/").parse().unwrap(),
        )
        .with_token_provider(Arc::new(StaticToken(AtomicUsize::new(0))))
        .with_maximum_mutation_retries(0),
    )
    .unwrap();
    let action = client
        .registry_contract(Some("preparer"))
        .await
        .unwrap()
        .value
        .select_action("incorporate-company", "preparer")
        .unwrap();
    let other_action = client
        .registry_contract(Some("preparer"))
        .await
        .unwrap()
        .value
        .select_action("incorporate-company", "preparer")
        .unwrap();
    let inputs = Map::from_iter([(
        "reference".to_owned(),
        json!("00000000-0000-4000-8000-000000000001"),
    )]);

    let missing = BRegActionInvocationRequest::new(&action, inputs.clone(), None)
        .err()
        .unwrap();
    assert_eq!(missing, BRegActionError::TargetConditionsMissing);
    assert!(missing.to_string().contains("action_target_conditions"));

    let request = BRegActionAvailabilityRequest::new(&action, "reference", inputs.clone()).unwrap();
    for _ in invalid_availability {
        let error = client
            .action_availability(&action, &request)
            .await
            .err()
            .unwrap();
        assert_action_body_error(error);
    }
    let availability = client
        .action_availability(&action, &request)
        .await
        .expect("additive availability")
        .value;
    assert_eq!(availability.available(), Some(true));
    assert_eq!(availability.observed_revision(), Some(3));

    let request = BRegActionTargetConditionsRequest::new(&action, inputs.clone()).unwrap();
    for _ in invalid_conditions {
        let error = client
            .action_target_conditions(&action, &request)
            .await
            .err()
            .unwrap();
        assert_action_body_error(error);
    }
    let conditions = client
        .action_target_conditions(&action, &request)
        .await
        .expect("additive target conditions")
        .value;
    assert_eq!(
        serde_json::to_value(&conditions).unwrap(),
        json!({"preconditions":{"reference":{"ifMatch":"\"r3\""}}})
    );
    let other_inputs = Map::from_iter([(
        "reference".to_owned(),
        json!("00000000-0000-4000-8000-000000000002"),
    )]);
    assert!(BRegActionInvocationRequest::new(&action, other_inputs, Some(&conditions)).is_err());
    assert_eq!(
        BRegActionInvocationRequest::new(&other_action, inputs.clone(), Some(&conditions)).err(),
        Some(BRegActionError::TargetConditionBindingMismatch)
    );

    let request =
        BRegActionInvocationRequest::new(&action, inputs.clone(), Some(&conditions)).unwrap();
    let key = BRegIdempotencyKey::parse("incorporate-1").unwrap();

    // A caller-held prepared command still requires the exact canonical body.
    let prepared = client.prepare_action(&action, &request, &key).unwrap();
    let mut saved: Value = serde_json::from_slice(prepared.as_bytes()).unwrap();
    let body = saved["body"].as_str().unwrap();
    let extended = body.replace(
        r#"{"ifMatch":"\"r3\""}"#,
        r#"{"ifMatch":"\"r3\"","extra":true}"#,
    );
    assert_ne!(extended, body);
    saved["body"] = json!(extended);
    let saved = BRegPreparedAction::from_slice(&serde_json::to_vec(&saved).unwrap()).unwrap();
    assert!(client
        .recover_action(&action, &saved, &inputs, &key)
        .is_err());

    for _ in invalid_receipts {
        let error = client
            .invoke_action(&action, &request, &key)
            .await
            .err()
            .unwrap();
        assert!(error.is_outcome_unknown());
        assert_action_body_error(error);
    }
    let receipt = client
        .invoke_action(&action, &request, &key)
        .await
        .expect("additive receipt")
        .value;
    let result = &receipt.results()["record-incorporation"];
    assert_eq!(result.revision(), 4);
    assert_eq!(
        result.record_identifier().to_string(),
        inputs["reference"].as_str().unwrap()
    );
    assert_eq!(
        receipt.application_identifier().to_string(),
        "00000000-0000-4000-8000-000000000010"
    );
    assert!(state.responses.lock().unwrap().is_empty());
    server.abort();
}

fn assert_action_body_error(error: BaseRegistryClientError) {
    assert!(
        matches!(
            error,
            BaseRegistryClientError::Protocol {
                status: 200,
                failure: BRegProtocolFailure::Body,
                ..
            }
        ),
        "{error}"
    );
}
