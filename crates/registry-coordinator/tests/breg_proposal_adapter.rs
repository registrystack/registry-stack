// SPDX-License-Identifier: Apache-2.0
//! The BReg Proposal calls and the follow of one Proposal through the
//! configured adapters, against a stub BReg that serves one pinned Proposal
//! Action and one Proposal.
mod support;

use std::sync::{Arc, Mutex};

use registry_breg_client::{BRegActionMode, BRegProblemCode};
use registry_coordinator::{
    adapters::HttpAdapters,
    breg_action::ActionContract,
    definition::{CompletionDefinition, CompletionKind},
    protocol::{
        AdapterSet, AttemptCaller, CallOutcome, CallRequest, CompletionObservation, Operation,
        ProposalObservation,
    },
};
use serde_json::{json, Value};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const ID: &str = "00000000-0000-4000-8000-000000000001";
const RECORD: &str = "00000000-0000-4000-8000-000000000002";
const REVISION: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FINGERPRINT: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const EFFECT: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const TRACE: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const KEY: &str = "durable-proposal-key";
const START: &str = "/tenant/base/v1/actions/update-item";
const GET: &str = "/tenant/base/v1/proposals/00000000-0000-4000-8000-000000000001";
const REVIEW_STATUS: &str =
    "/tenant/base/v1/proposals/00000000-0000-4000-8000-000000000001/review-status";

fn metadata() -> Value {
    json!({
        "id":"fixture-registry", "version":"1", "revision":REVISION,
        "metadataVersion":"2", "recordTypes":[], "operations":[],
        "actions":[{
            "id":"update-item", "route":"/v1/actions/update-item", "conditionRoute":null,
            "apiName":"updateItem", "revision":FINGERPRINT, "display":{},
            "execution":{"mode":"proposal"}, "inputMode":"fixed", "maximumInputStringBytes":null,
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
            "requiredConditionKeys":[],
            "resultEffects":[{"effect":"item", "recordType":"item", "operation":"patch"}],
            "access":{"selectedProfile":"writer"},
            "routes":{
                "start":{"method":"POST", "path":"/v1/actions/update-item",
                    "operationId":"actions.update-item.start", "requiresIdempotencyKey":true,
                    "inputSchema":"action-update-item-invoke-input",
                    "responseSchema":"action-update-item-invoke-response"}
            },
            "bounds":{"maximumTargets":16, "maximumFieldMutations":128, "maximumSnapshotBytes":2097152}
        }],
        "proposals":{"method":"GET", "path":"/v1/proposals", "accessProfiles":["writer"],
            "get":{"method":"GET", "path":"/v1/proposals/{proposal_id}", "accessProfiles":["writer"]},
            "actions":[{"actionId":"update-item", "accessProfile":"writer", "readableInputs":["label"],
                "operations":["get", "submit", "cancel"]}]}
    })
}

fn link(operation: &str, revision: u64) -> Value {
    json!({"method":"POST", "path":format!("/v1/proposals/{ID}/{operation}"),
        "accessProfile":"writer", "operation":operation,
        "ifMatch":format!("\"proposal-revision-{revision}\"")})
}

/// One Proposal document as BReg serves it. The turn follows the state:
/// a draft is the party's, a terminal Proposal nobody's, and a submitted
/// one the official's unless the case says otherwise.
fn proposal(state: &str, version: u32, revision: u64) -> Value {
    let mut links = json!({"self":{"method":"GET", "path":format!("/v1/proposals/{ID}"),
        "accessProfile":"writer", "operation":"get"}});
    let turn = match state {
        "draft" => {
            links["submit"] = link("submit", revision);
            links["cancel"] = link("cancel", revision);
            "party"
        }
        "submitted" => {
            links["cancel"] = link("cancel", revision);
            "official"
        }
        _ => "nobody",
    };
    let mut value = json!({"id":ID, "actionId":"update-item", "actionRevision":FINGERPRINT,
        "input":{"label":"Original"}, "submissionVersion":version, "revision":revision,
        "state":state, "turn":turn, "links":links});
    if state != "draft" {
        value["effectDigest"] = json!(EFFECT);
    }
    if state == "applied" {
        value["application"] = json!({"applicationId":RECORD, "submissionVersion":version,
            "effectDigest":EFFECT,
            "resultLinks":[{"recordType":"item", "recordId":RECORD, "revision":2}]});
    }
    value
}

fn decided(mut value: Value, status: &str) -> Value {
    value["decision"] = json!({"status":status, "decidedAt":"2026-09-19T00:01:00.000001Z",
        "publicReason":"Synthetic public reason."});
    value
}

fn with_review_status(mut value: Value) -> Value {
    value["links"]["reviewStatus"] = json!({
        "method":"GET", "path":format!("/v1/proposals/{ID}/review-status"),
        "accessProfile":"writer", "operation":"get-review-status"
    });
    value
}

fn response(status: u16, value: Value) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("traceparent", TRACE)
        .insert_header("cache-control", "no-store")
        .insert_header("vary", "authorization, accept")
        .set_body_json(value)
}

fn problem(code: BRegProblemCode) -> ResponseTemplate {
    problem_response(code.status(), code.code(), code.detail())
}

fn problem_response(status: u16, code: &str, detail: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("traceparent", TRACE)
        .insert_header("cache-control", "no-store")
        .set_body_raw(
            json!({"type":format!("https://id.registrystack.org/problems/registry-breg/{}",
                code.replace('.', "/")),
                "title":"Refused", "status":status, "code":code,
                "detail":detail, "traceId":"4bf92f3577b34da6a3ce929d0e0e4736"})
            .to_string(),
            "application/problem+json",
        )
}

/// What the stub answers to a Proposal Get.
#[derive(Clone)]
enum Current {
    Proposal(Value),
    Problem(BRegProblemCode),
    Status(u16),
}

struct Fixture {
    server: MockServer,
    adapters: HttpAdapters,
    current: Arc<Mutex<Current>>,
    _root: tempfile::TempDir,
    issuer: registry_platform_testing::TestAuthorizationServer,
}

impl Fixture {
    async fn start() -> Self {
        Self::with_metadata(metadata()).await
    }

    async fn with_metadata(metadata: Value) -> Self {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/tenant/base/v1/registry"))
            .respond_with(response(200, metadata))
            .mount(&server)
            .await;
        let current = Arc::new(Mutex::new(Current::Proposal(proposal("draft", 1, 1))));
        let answer = current.clone();
        Mock::given(method("GET"))
            .and(path(GET))
            .respond_with(
                move |_: &wiremock::Request| match answer.lock().unwrap().clone() {
                    Current::Proposal(value) => response(200, value),
                    Current::Problem(code) => problem(code),
                    Current::Status(status) => ResponseTemplate::new(status)
                        .insert_header("traceparent", TRACE)
                        .insert_header("cache-control", "no-store"),
                },
            )
            .mount(&server)
            .await;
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
        let adapters = HttpAdapters::new(&config).unwrap();
        Self {
            server,
            adapters,
            current,
            _root: root,
            issuer,
        }
    }

    fn answer(&self, current: Current) {
        *self.current.lock().unwrap() = current;
    }

    async fn posts(&self, to: &str) -> Vec<wiremock::Request> {
        self.server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|request| request.method == "POST" && request.url.path() == to)
            .collect()
    }

    async fn run(&self, command: &CallRequest) -> CallOutcome {
        let prepared = self
            .adapters
            .prepare(command)
            .await
            .unwrap_or_else(|_| panic!("valid Proposal preparation"))
            .expect("a Proposal mutation is prepared");
        self.adapters.call_prepared(command, Some(&prepared)).await
    }
}

fn command(operation: Operation, input: Value, key: Option<&str>) -> CallRequest {
    CallRequest {
        connection: "applications".into(),
        operation,
        input,
        idempotency_key: key.map(Into::into),
        operation_contract: Some(ActionContract {
            action_id: "update-item".into(),
            action_revision: FINGERPRINT.into(),
            mode: BRegActionMode::Proposal,
        }),
    }
}

fn start_input() -> Value {
    json!({"input":{"targetId":RECORD, "label":"Original"}})
}

fn receipt(state: &str, version: u32) -> Value {
    json!({"proposalId":ID, "actionId":"update-item", "actionRevision":FINGERPRINT,
        "submissionVersion":version, "state":state})
}

fn success(outcome: CallOutcome) -> Value {
    match outcome {
        CallOutcome::Success(value) => value,
        CallOutcome::Refused { code } => panic!("refused: {code}"),
        CallOutcome::Uncertain { code } => panic!("uncertain: {code}"),
        _ => panic!("expected a Proposal receipt"),
    }
}

#[tokio::test]
async fn start_sends_one_frozen_start_and_replays_it_under_the_same_key() {
    let fixture = Fixture::start().await;
    Mock::given(method("POST"))
        .and(path(START))
        .respond_with(response(201, proposal("draft", 1, 1)))
        .expect(2)
        .mount(&fixture.server)
        .await;
    let start = command(Operation::StartProposal, start_input(), Some(KEY));
    for _ in 0..2 {
        assert_eq!(success(fixture.run(&start).await), receipt("draft", 1));
    }
    let starts = fixture.posts(START).await;
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[0].body, starts[1].body);
    assert!(starts
        .iter()
        .all(|request| request.headers["idempotency-key"] == KEY));
    assert_eq!(
        serde_json::from_slice::<Value>(&starts[0].body).unwrap(),
        start_input()
    );
    fixture.issuer.stop().await;
}

#[tokio::test]
async fn submit_sends_start_then_submit_as_two_frozen_commands_with_stable_keys() {
    let fixture = Fixture::start().await;
    Mock::given(method("POST"))
        .and(path(START))
        .respond_with(response(201, proposal("draft", 1, 1)))
        .expect(2)
        .mount(&fixture.server)
        .await;
    let submit = format!("/tenant/base/v1/proposals/{ID}/submit");
    Mock::given(method("POST"))
        .and(path(submit.as_str()))
        .respond_with(response(200, proposal("submitted", 1, 2)))
        .expect(2)
        .mount(&fixture.server)
        .await;
    let command = command(Operation::SubmitProposal, start_input(), Some(KEY));
    for _ in 0..2 {
        assert_eq!(
            success(fixture.run(&command).await),
            receipt("submitted", 1)
        );
    }
    let starts = fixture.posts(START).await;
    let submits = fixture.posts(&submit).await;
    assert_eq!((starts.len(), submits.len()), (2, 2));
    assert!(starts
        .iter()
        .all(|request| request.headers["idempotency-key"] == KEY));
    let submit_key = format!("{KEY}:submit");
    assert!(submits
        .iter()
        .all(|request| request.headers["idempotency-key"] == submit_key.as_str()));
    assert_eq!(submits[0].body, submits[1].body);
    assert!(submits
        .iter()
        .all(|request| request.headers["if-match"] == "\"proposal-revision-1\""));
    fixture.issuer.stop().await;
}

fn party_lease(number: i16) -> AttemptCaller<'static> {
    AttemptCaller::Party {
        party: "feabcdef-1234-4567-89ab-cdef1234abcd".parse().unwrap(),
        subject: "verified-subject",
        run_id: "00000000-0000-4000-8000-0000000000b2".parse().unwrap(),
        step: "file-change",
        number,
    }
}

fn assert_lease_headers(request: &wiremock::Request, caller: AttemptCaller<'_>) {
    let expected = match caller {
        AttemptCaller::Service => None,
        AttemptCaller::Party {
            party,
            subject,
            run_id,
            step,
            number,
        } => Some([
            party.to_string(),
            subject.to_owned(),
            run_id.to_string(),
            step.to_owned(),
            number.to_string(),
        ]),
    };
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
        let values = request
            .headers
            .get_all(name)
            .iter()
            .map(|value| value.as_bytes());
        assert!(
            values.eq(expected.as_ref().map(|headers| headers[index].as_bytes())),
            "unexpected {name} on {}",
            request.url.path()
        );
    }
}

async fn assert_proposal_retry(operation: Operation, callers: [AttemptCaller<'_>; 2]) {
    let fixture = Fixture::start().await;
    let submitting = operation == Operation::SubmitProposal;
    let submit = format!("{GET}/submit");
    // Lose the final receipt so the next lease must replay the frozen command.
    let (last_path, status) = if submitting {
        (submit.as_str(), 200)
    } else {
        (START, 201)
    };
    Mock::given(method("POST"))
        .and(path(last_path))
        .respond_with(response(status, json!({})))
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&fixture.server)
        .await;
    Mock::given(method("POST"))
        .and(path(START))
        .respond_with(response(201, proposal("draft", 1, 1)))
        .mount(&fixture.server)
        .await;
    if submitting {
        Mock::given(method("POST"))
            .and(path(submit.as_str()))
            .respond_with(response(200, proposal("submitted", 1, 2)))
            .mount(&fixture.server)
            .await;
    }

    let command = command(operation, start_input(), Some(KEY));
    let prepared = match fixture.adapters.prepare_as(&command, callers[0]).await {
        Ok(Some(prepared)) => prepared,
        Err(CallOutcome::Refused { code }) => {
            panic!("{} preparation refused: {code}", operation.as_str())
        }
        _ => panic!("expected a prepared Proposal start"),
    };
    match fixture
        .adapters
        .call_attempt_as(&command, Some(&prepared), false, callers[0])
        .await
    {
        CallOutcome::Uncertain { code } => assert_eq!(code, "transport-uncertain"),
        CallOutcome::Refused { code } => panic!("Proposal dispatch refused: {code}"),
        _ => panic!("expected uncertainty after the unreadable receipt"),
    }
    let retry = fixture
        .adapters
        .call_attempt_as(&command, Some(&prepared), true, callers[1])
        .await;
    assert_eq!(
        success(retry),
        receipt(if submitting { "submitted" } else { "draft" }, 1)
    );

    let requests = fixture.server.received_requests().await.unwrap();
    fixture.issuer.stop().await;
    // Proposal Actions have no target-conditions route. Preparation reads only metadata.
    let per_attempt = if submitting { 3 } else { 2 };
    assert_eq!(requests.len(), 1 + 2 * per_attempt);
    let (first, replay) = requests[1..].split_at(per_attempt);
    for metadata in [&requests[0], &first[0], &replay[0]] {
        assert_eq!(metadata.url.path(), "/tenant/base/v1/registry");
        assert_lease_headers(metadata, AttemptCaller::Service);
    }
    for (attempt, caller) in [first, replay].into_iter().zip(callers) {
        let start = &attempt[1];
        assert_eq!(start.url.path(), START);
        assert_lease_headers(start, caller);
        assert_eq!(start.headers["idempotency-key"], KEY);
        if submitting {
            let transition = &attempt[2];
            assert_eq!(transition.url.path(), submit);
            assert_lease_headers(transition, caller);
            assert_eq!(
                transition.headers["idempotency-key"],
                format!("{KEY}:submit")
            );
            assert_eq!(transition.headers["if-match"], "\"proposal-revision-1\"");
            assert_eq!(transition.body, b"{}");
        }
    }
    assert_eq!(first[1].body, replay[1].body);
    assert_eq!(
        serde_json::from_slice::<Value>(&first[1].body).unwrap(),
        start_input()
    );
}

#[tokio::test]
async fn party_start_proposal_replays_the_frozen_start_with_the_current_lease() {
    assert_proposal_retry(Operation::StartProposal, [party_lease(1), party_lease(2)]).await;
}

#[tokio::test]
async fn party_submit_proposal_replays_start_and_submit_with_the_current_lease() {
    assert_proposal_retry(Operation::SubmitProposal, [party_lease(1), party_lease(2)]).await;
}

#[tokio::test]
async fn service_proposal_retries_carry_no_statement_or_run_headers() {
    for operation in [Operation::StartProposal, Operation::SubmitProposal] {
        assert_proposal_retry(operation, [AttemptCaller::Service; 2]).await;
    }
}

fn assert_proposal_get(requests: &[wiremock::Request], caller: AttemptCaller<'_>) {
    let [metadata, get] = requests else {
        panic!("expected only metadata and Proposal GET")
    };
    assert_eq!(metadata.method, "GET");
    assert_eq!(metadata.url.path(), "/tenant/base/v1/registry");
    assert_lease_headers(metadata, AttemptCaller::Service);
    assert_eq!(get.method, "GET");
    assert_eq!(get.url.path(), GET);
    assert_lease_headers(get, caller);
}

async fn assert_read_retry(callers: [AttemptCaller<'_>; 2]) {
    let fixture = Fixture::start().await;
    let read = command(Operation::ReadProposal, json!({"proposalId":ID}), None);
    fixture.answer(Current::Problem(BRegProblemCode::ServiceUnavailable));
    match fixture
        .adapters
        .call_attempt_as(&read, None, false, callers[0])
        .await
    {
        CallOutcome::Retryable { code, .. } => assert_eq!(code, "transport-unavailable"),
        CallOutcome::Refused { code } => panic!("Proposal read refused: {code}"),
        _ => panic!("expected a retry after the unavailable Proposal read"),
    }
    fixture.answer(Current::Proposal(proposal("submitted", 1, 2)));
    let retry = fixture
        .adapters
        .call_attempt_as(&read, None, true, callers[1])
        .await;
    assert_eq!(success(retry), receipt("submitted", 1));

    let requests = fixture.server.received_requests().await.unwrap();
    fixture.issuer.stop().await;
    assert_proposal_get(&requests[..2], callers[0]);
    assert_proposal_get(&requests[2..], callers[1]);
}

async fn assert_cancel_retry(callers: [AttemptCaller<'_>; 3]) {
    let fixture = Fixture::start().await;
    let cancel = format!("{GET}/cancel");
    // Both transition receipts are unreadable. Only the last GET confirms cancellation.
    Mock::given(method("POST"))
        .and(path(cancel.as_str()))
        .respond_with(response(200, json!({})))
        .mount(&fixture.server)
        .await;
    fixture.answer(Current::Proposal(proposal("submitted", 1, 2)));
    let command = command(
        Operation::CancelProposal,
        json!({"proposalId":ID}),
        Some(KEY),
    );
    let prepared = match fixture.adapters.prepare_as(&command, callers[0]).await {
        Ok(Some(prepared)) => prepared,
        Err(CallOutcome::Refused { code }) => panic!("cancel preparation refused: {code}"),
        _ => panic!("expected a prepared cancel transition"),
    };
    let preparation = fixture.server.received_requests().await.unwrap();
    assert_proposal_get(&preparation, callers[0]);
    let mut seen = preparation.len();
    for &caller in &callers[..2] {
        match fixture
            .adapters
            .call_attempt_as(&command, Some(&prepared), false, caller)
            .await
        {
            CallOutcome::Uncertain { code } => assert_eq!(code, "transport-uncertain"),
            CallOutcome::Refused { code } => panic!("cancel refused: {code}"),
            _ => panic!("expected uncertainty after the unreadable cancel receipt"),
        }
        let requests = fixture.server.received_requests().await.unwrap();
        let (transition, reads) = requests[seen..].split_last().expect("cancel transition");
        assert_proposal_get(reads, caller);
        assert_eq!(transition.method, "POST");
        assert_eq!(transition.url.path(), cancel);
        assert_lease_headers(transition, caller);
        assert_eq!(transition.headers["idempotency-key"], KEY);
        assert_eq!(transition.headers["if-match"], "\"proposal-revision-2\"");
        assert_eq!(transition.body, b"{}");
        seen = requests.len();
    }
    fixture.answer(Current::Proposal(proposal("cancelled", 1, 3)));
    let settled = fixture
        .adapters
        .call_attempt_as(&command, Some(&prepared), true, callers[2])
        .await;
    assert_eq!(success(settled), receipt("cancelled", 1));
    let requests = fixture.server.received_requests().await.unwrap();
    fixture.issuer.stop().await;
    assert_proposal_get(&requests[seen..], callers[2]);
}

#[tokio::test]
async fn party_read_proposal_uses_the_current_lease_on_each_attempt() {
    assert_read_retry([party_lease(1), party_lease(2)]).await;
}

#[tokio::test]
async fn party_cancel_proposal_replays_with_the_current_lease_until_cancelled() {
    assert_cancel_retry([party_lease(1), party_lease(2), party_lease(3)]).await;
}

#[tokio::test]
async fn service_read_and_cancel_proposal_retries_carry_no_statement_or_run_headers() {
    assert_read_retry([AttemptCaller::Service; 2]).await;
    assert_cancel_retry([AttemptCaller::Service; 3]).await;
}

async fn assert_forbidden_proposal_metadata(answer: ResponseTemplate) {
    for operation in [Operation::StartProposal, Operation::SubmitProposal] {
        let fixture = Fixture::start().await;
        let command = command(operation, start_input(), Some(KEY));
        let adapters = &fixture.adapters;
        let Ok(Some(prepared)) = adapters.prepare_as(&command, party_lease(1)).await else {
            panic!("expected a prepared Proposal start")
        };
        Mock::given(method("GET"))
            .and(path("/tenant/base/v1/registry"))
            .respond_with(answer.clone())
            .with_priority(1)
            .mount(&fixture.server)
            .await;
        let preparation = adapters.prepare_as(&command, party_lease(2)).await;
        let execution = adapters
            .call_attempt_as(&command, Some(&prepared), true, party_lease(2))
            .await;
        let requests = fixture.server.received_requests().await.unwrap();
        fixture.issuer.stop().await;
        assert_eq!(requests.len(), 3);
        for metadata in &requests {
            assert_eq!(metadata.method, "GET");
            assert_eq!(metadata.url.path(), "/tenant/base/v1/registry");
            assert_lease_headers(metadata, AttemptCaller::Service);
        }
        let Err(CallOutcome::Refused { code }) = preparation else {
            panic!("expected a refusal during Proposal preparation")
        };
        assert_eq!(code, "product-forbidden");
        let CallOutcome::Refused { code } = execution else {
            panic!("expected a refusal during Proposal execution")
        };
        assert_eq!(code, "product-forbidden");
    }
}

#[tokio::test]
async fn bare_metadata_403_on_party_start_and_submit_is_product_forbidden() {
    assert_forbidden_proposal_metadata(ResponseTemplate::new(403)).await;
}

#[tokio::test]
async fn unrecognized_metadata_problem_403_on_party_start_and_submit_is_product_forbidden() {
    assert_forbidden_proposal_metadata(problem_response(403, "future.refused", "Future refusal"))
        .await;
}

async fn assert_forbidden_read_and_cancel_metadata(answer: ResponseTemplate) {
    let fixture = Fixture::start().await;
    fixture.answer(Current::Proposal(proposal("submitted", 1, 2)));
    let read = command(Operation::ReadProposal, json!({"proposalId":ID}), None);
    let cancel = command(
        Operation::CancelProposal,
        json!({"proposalId":ID}),
        Some(KEY),
    );
    let Ok(Some(prepared)) = fixture.adapters.prepare_as(&cancel, party_lease(1)).await else {
        panic!("expected a prepared cancel transition")
    };
    let baseline = fixture.server.received_requests().await.unwrap().len();
    Mock::given(method("GET"))
        .and(path("/tenant/base/v1/registry"))
        .respond_with(answer)
        .with_priority(1)
        .mount(&fixture.server)
        .await;
    let mut outcomes = Vec::new();
    for (label, caller) in [
        ("party", party_lease(2)),
        ("service", AttemptCaller::Service),
    ] {
        let read_outcome = fixture
            .adapters
            .call_attempt_as(&read, None, true, caller)
            .await;
        let cancel_preparation = fixture.adapters.prepare_as(&cancel, caller).await;
        let cancel_execution = fixture
            .adapters
            .call_attempt_as(&cancel, Some(&prepared), true, caller)
            .await;
        outcomes.push((label, read_outcome, cancel_preparation, cancel_execution));
    }
    let requests = fixture.server.received_requests().await.unwrap();
    fixture.issuer.stop().await;
    assert_eq!(baseline, 2);
    let after = &requests[baseline..];
    assert_eq!(after.len(), 6);
    for metadata in after {
        assert_eq!(metadata.method, "GET");
        assert_eq!(metadata.url.path(), "/tenant/base/v1/registry");
        assert_lease_headers(metadata, AttemptCaller::Service);
    }
    for (label, read_outcome, cancel_preparation, cancel_execution) in outcomes {
        let Err(CallOutcome::Refused { code }) = cancel_preparation else {
            panic!("expected a refusal during {label} cancel preparation")
        };
        assert_eq!(code, "product-forbidden", "{label} cancel preparation");
        for (phase, outcome) in [
            ("read", read_outcome),
            ("cancel execution", cancel_execution),
        ] {
            let CallOutcome::Refused { code } = outcome else {
                panic!("expected a refusal during {label} {phase}")
            };
            assert_eq!(code, "product-forbidden", "{label} {phase}");
        }
    }
}

#[tokio::test]
async fn bare_metadata_403_on_read_and_cancel_is_product_forbidden() {
    assert_forbidden_read_and_cancel_metadata(ResponseTemplate::new(403)).await;
}

#[tokio::test]
async fn unrecognized_metadata_problem_403_on_read_and_cancel_is_product_forbidden() {
    assert_forbidden_read_and_cancel_metadata(problem_response(
        403,
        "future.refused",
        "Future refusal",
    ))
    .await;
}

#[tokio::test]
async fn acting_for_not_held_metadata_403_on_read_and_cancel_is_product_forbidden() {
    assert_forbidden_read_and_cancel_metadata(problem(BRegProblemCode::ActingForNotHeld)).await;
}

#[tokio::test]
async fn start_and_submit_refuse_an_immediate_action_pin_before_any_mutation() {
    let fixture = Fixture::start().await;
    for operation in [Operation::StartProposal, Operation::SubmitProposal] {
        let mut command = command(operation, start_input(), Some(KEY));
        command.operation_contract.as_mut().unwrap().mode = BRegActionMode::Immediate;
        assert!(matches!(
            fixture.adapters.prepare(&command).await,
            Err(CallOutcome::Refused { .. })
        ));
    }
    assert!(fixture
        .server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .all(|request| request.method == "GET"));
    fixture.issuer.stop().await;
}

#[tokio::test]
async fn cancel_rebinds_to_the_current_proposal_and_sends_nothing_once_cancelled() {
    let fixture = Fixture::start().await;
    let cancel = format!("/tenant/base/v1/proposals/{ID}/cancel");
    Mock::given(method("POST"))
        .and(path(cancel.as_str()))
        .respond_with(response(200, proposal("cancelled", 1, 3)))
        .expect(1)
        .mount(&fixture.server)
        .await;
    fixture.answer(Current::Proposal(proposal("submitted", 1, 2)));
    let command = command(
        Operation::CancelProposal,
        json!({"proposalId":ID}),
        Some(KEY),
    );
    let prepared = fixture
        .adapters
        .prepare(&command)
        .await
        .unwrap_or_else(|_| panic!("valid cancel preparation"))
        .expect("a cancel is prepared");
    assert!(fixture.posts(&cancel).await.is_empty());
    assert_eq!(
        success(
            fixture
                .adapters
                .call_prepared(&command, Some(&prepared))
                .await
        ),
        receipt("cancelled", 1)
    );
    let sent = fixture.posts(&cancel).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].headers["idempotency-key"], KEY);
    assert_eq!(sent[0].headers["if-match"], "\"proposal-revision-2\"");
    // The retry after an uncertain answer finds the Proposal cancelled.
    fixture.answer(Current::Proposal(proposal("cancelled", 1, 3)));
    assert_eq!(
        success(
            fixture
                .adapters
                .call_prepared(&command, Some(&prepared))
                .await
        ),
        receipt("cancelled", 1)
    );
    assert_eq!(fixture.posts(&cancel).await.len(), 1);
    fixture.issuer.stop().await;
}

#[tokio::test]
async fn read_returns_the_pinned_actions_proposal_and_refuses_another_actions() {
    let fixture = Fixture::start().await;
    let read = command(Operation::ReadProposal, json!({"proposalId":ID}), None);
    fixture.answer(Current::Proposal(proposal("submitted", 1, 2)));
    assert_eq!(
        success(fixture.adapters.call(&read).await),
        receipt("submitted", 1)
    );
    let mut other = proposal("submitted", 1, 2);
    other["actionId"] = json!("another-action");
    fixture.answer(Current::Proposal(other));
    match fixture.adapters.call(&read).await {
        CallOutcome::Refused { code } => assert_eq!(code, "invalid-command"),
        _ => panic!("a Proposal of another Action is not this read's"),
    }
    let mut extra = read.clone();
    extra.input["action"] = json!("another-action");
    match fixture.adapters.call(&extra).await {
        CallOutcome::Refused { code } => assert_eq!(code, "invalid-command"),
        _ => panic!("the read input names only a Proposal"),
    }
    assert!(fixture
        .server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .all(|request| request.method == "GET"));
    fixture.issuer.stop().await;
}

fn describe(read: &CompletionObservation) -> String {
    match read {
        CompletionObservation::Settled(value) => format!("settled {}", value["outcome"]),
        CompletionObservation::Pending { .. } => "pending".into(),
        CompletionObservation::Retryable { code, .. } => format!("retryable {code}"),
        CompletionObservation::Hold { code } => format!("hold {code}"),
        CompletionObservation::Followed { read, .. } => describe(read),
    }
}

fn completion() -> CompletionDefinition {
    CompletionDefinition {
        kind: CompletionKind::BregProposal {},
        output: json!({}),
        revision: format!("sha256:{}", "0".repeat(64)),
    }
}

fn party_wait_lease() -> AttemptCaller<'static> {
    let mut caller = party_lease(2);
    let AttemptCaller::Party { step, .. } = &mut caller else {
        unreachable!()
    };
    *step = "wait-for-decision";
    caller
}

async fn observe_submission(fixture: &Fixture, caller: AttemptCaller<'_>) -> CompletionObservation {
    fixture
        .adapters
        .observe_completion_as(
            &command(Operation::SubmitProposal, start_input(), Some(KEY)),
            &receipt("submitted", 1),
            &completion(),
            caller,
        )
        .await
}

async fn assert_observation(caller: AttemptCaller<'_>, answer: Current, expected: &str) {
    let fixture = Fixture::start().await;
    let answered = matches!(answer, Current::Proposal(_));
    fixture.answer(answer);
    let read = observe_submission(&fixture, caller).await;
    let requests = fixture.server.received_requests().await.unwrap();
    fixture.issuer.stop().await;
    assert_eq!(describe(&read), expected);
    assert_eq!(
        matches!(read, CompletionObservation::Followed { .. }),
        answered
    );
    assert_proposal_get(&requests, caller);
}

#[tokio::test]
async fn observation_of_a_party_proposal_carries_all_five_headers_under_the_wait_lease() {
    assert_observation(
        party_wait_lease(),
        Current::Proposal(proposal("submitted", 1, 2)),
        "pending",
    )
    .await;
}

#[tokio::test]
async fn observation_of_a_service_proposal_carries_no_statement() {
    assert_observation(
        AttemptCaller::Service,
        Current::Proposal(proposal("submitted", 1, 2)),
        "pending",
    )
    .await;
    assert_observation(
        AttemptCaller::Service,
        Current::Problem(BRegProblemCode::ActingForNotHeld),
        "hold proposal-unreadable",
    )
    .await;
}

#[tokio::test]
async fn not_held_on_an_observation_holds_the_wait_with_mandate_not_held() {
    assert_observation(
        party_wait_lease(),
        Current::Problem(BRegProblemCode::ActingForNotHeld),
        "hold mandate-not-held",
    )
    .await;
}

#[tokio::test]
async fn other_forbidden_answers_on_a_party_observation_stay_proposal_unreadable() {
    for answer in [
        Current::Problem(BRegProblemCode::ProposalSubjectNotCaller),
        Current::Status(403),
        Current::Problem(BRegProblemCode::AuthenticationRefused),
        Current::Problem(BRegProblemCode::ResourceNotFound),
    ] {
        assert_observation(party_wait_lease(), answer, "hold proposal-unreadable").await;
    }
}

#[tokio::test]
async fn refused_metadata_on_a_party_observation_stays_proposal_unreadable() {
    let fixture = Fixture::start().await;
    Mock::given(method("GET"))
        .and(path("/tenant/base/v1/registry"))
        .respond_with(problem(BRegProblemCode::ActingForNotHeld))
        .with_priority(1)
        .mount(&fixture.server)
        .await;
    let read = observe_submission(&fixture, party_wait_lease()).await;
    let requests = fixture.server.received_requests().await.unwrap();
    fixture.issuer.stop().await;
    assert_eq!(describe(&read), "hold proposal-unreadable");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/tenant/base/v1/registry");
    assert_lease_headers(&requests[0], AttemptCaller::Service);
}

#[tokio::test]
async fn a_register_fault_on_a_party_observation_keeps_the_wait_pending() {
    for (answer, expected) in [
        (Current::Status(408), "retryable transport-unavailable"),
        (Current::Status(429), "retryable rate-limited"),
        (
            Current::Problem(BRegProblemCode::ServiceUnavailable),
            "retryable transport-unavailable",
        ),
    ] {
        assert_observation(party_wait_lease(), answer, expected).await;
    }
}

/// The observation table of the product contract, for each operation that
/// follows a Proposal. The run's own submission is version 1.
#[tokio::test]
async fn each_follow_turns_the_current_proposal_into_the_contract_observation() {
    let fixture = Fixture::start().await;
    let returned_to_party = {
        let mut value = proposal("submitted", 1, 3);
        value["turn"] = json!("party");
        value
    };
    let changes_requested = decided(returned_to_party.clone(), "changes-requested");
    let unassigned = {
        let mut value = proposal("submitted", 1, 3);
        value["turn"] = json!("nobody");
        value
    };
    let refused_handoff = {
        let mut value = proposal("submitted", 1, 3);
        value["handoffRefusal"] = json!({"code":"review.initiator-required"});
        value
    };
    let another_actions = {
        let mut value = proposal("submitted", 1, 3);
        value["actionId"] = json!("another-action");
        value
    };
    let malformed_blocked = {
        let mut value = package_blocked(1);
        value["blockedReason"] = json!("Unknown block");
        value
    };
    let cases: Vec<(&str, Current, [&str; 3])> = vec![
        (
            "applied",
            Current::Proposal(decided(proposal("applied", 1, 4), "approved")),
            ["settled \"applied\""; 3],
        ),
        (
            "rejected",
            Current::Proposal(decided(proposal("rejected", 1, 4), "rejected")),
            ["settled \"rejected\""; 3],
        ),
        (
            "cancelled",
            Current::Proposal(proposal("cancelled", 1, 4)),
            ["settled \"cancelled\""; 3],
        ),
        (
            "official",
            Current::Proposal(proposal("submitted", 1, 3)),
            ["pending"; 3],
        ),
        ("nobody", Current::Proposal(unassigned), ["pending"; 3]),
        (
            "party",
            Current::Proposal(returned_to_party),
            ["pending", "pending", "settled \"returned\""],
        ),
        (
            "changes requested",
            Current::Proposal(changes_requested),
            ["pending", "pending", "settled \"returned\""],
        ),
        (
            "pending scheduled retry",
            Current::Proposal(retry_progress(1, "nobody", "pending", "dependency-outage")),
            ["pending"; 3],
        ),
        (
            "applying scheduled retry",
            Current::Proposal(retry_progress(1, "nobody", "applying", "lease-expired")),
            ["pending"; 3],
        ),
        (
            "pending retry on party turn",
            Current::Proposal(retry_progress(1, "party", "pending", "dependency-outage")),
            ["pending", "pending", "settled \"returned\""],
        ),
        (
            "applying retry newer submission",
            Current::Proposal(retry_progress(2, "nobody", "applying", "lease-expired")),
            ["pending", "pending", "settled \"returned\""],
        ),
        (
            "draft",
            Current::Proposal(proposal("draft", 1, 3)),
            ["pending", "pending", "settled \"returned\""],
        ),
        (
            "newer submission",
            Current::Proposal(proposal("submitted", 2, 5)),
            ["pending", "pending", "settled \"returned\""],
        ),
        (
            "hand-off refused",
            Current::Proposal(refused_handoff),
            ["pending", "pending", "hold proposal-handoff-refused"],
        ),
        (
            "package-blocked party",
            Current::Proposal(package_blocked(1)),
            ["hold proposal-package-changed"; 3],
        ),
        (
            "package-blocked approved",
            Current::Proposal(decided(package_blocked(1), "approved")),
            ["hold proposal-package-changed"; 3],
        ),
        (
            "package-blocked status only",
            Current::Proposal(app_blocked(1, "party", "package-changed", "rebase", false)),
            ["hold proposal-package-changed"; 3],
        ),
        (
            "package-blocked newer submission",
            Current::Proposal(package_blocked(2)),
            ["hold proposal-package-changed"; 3],
        ),
        (
            "application-refused blocked",
            Current::Proposal(app_blocked(
                1,
                "party",
                "application-refused",
                "revise",
                false,
            )),
            ["hold proposal-application-blocked"; 3],
        ),
        (
            "attempts-exhausted blocked",
            Current::Proposal(app_blocked(
                1,
                "party",
                "attempts-exhausted",
                "correct-input",
                true,
            )),
            ["hold proposal-application-blocked"; 3],
        ),
        (
            "dependency-outage blocked",
            Current::Proposal(app_blocked(
                1,
                "official",
                "dependency-outage",
                "retry",
                true,
            )),
            ["hold proposal-application-blocked"; 3],
        ),
        (
            "target-outside-party blocked",
            Current::Proposal(app_blocked(
                1,
                "party",
                "target-outside-party",
                "cancel",
                true,
            )),
            ["hold proposal-application-blocked"; 3],
        ),
        (
            "application-blocked newer submission",
            Current::Proposal(app_blocked(
                2,
                "party",
                "application-refused",
                "correct-input",
                true,
            )),
            ["hold proposal-application-blocked"; 3],
        ),
        (
            "unknown blockedReason",
            Current::Proposal(malformed_blocked),
            ["hold invalid-response"; 3],
        ),
        (
            "401",
            Current::Problem(BRegProblemCode::AuthenticationRefused),
            ["hold proposal-unreadable"; 3],
        ),
        ("403", Current::Status(403), ["hold proposal-unreadable"; 3]),
        (
            "404",
            Current::Problem(BRegProblemCode::ResourceNotFound),
            ["hold proposal-unreadable"; 3],
        ),
        (
            "503",
            Current::Problem(BRegProblemCode::ServiceUnavailable),
            ["retryable transport-unavailable"; 3],
        ),
        (
            "another Action's Proposal",
            Current::Proposal(another_actions),
            ["hold completion-invalid-response"; 3],
        ),
    ];
    let operations = [
        Operation::ReadProposal,
        Operation::StartProposal,
        Operation::SubmitProposal,
    ];
    let accepted = receipt("submitted", 1);
    let mut wrong = vec![];
    for (name, current, expected) in cases {
        fixture.answer(current);
        for (operation, expected) in operations.iter().zip(expected) {
            let request = command(*operation, json!({}), None);
            let read = fixture
                .adapters
                .observe_completion(&request, &accepted, &completion())
                .await;
            let observed = describe(&read);
            if observed != expected {
                wrong.push(format!(
                    "{name} under {}: {observed}, wanted {expected}",
                    operation.as_str()
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "misread: {wrong:#?}");
    assert!(fixture
        .server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .all(|request| request.method == "GET"));
    fixture.issuer.stop().await;
}

#[tokio::test]
async fn follow_uses_only_proposal_get_when_review_progress_is_advertised() {
    let fixture = Fixture::start().await;
    let request = command(Operation::ReadProposal, json!({}), None);
    let accepted = receipt("submitted", 1);

    // A Casework stage transition leaves the ordinary BReg revision unchanged.
    for _ in 0..2 {
        fixture.answer(Current::Proposal(with_review_status(proposal(
            "submitted",
            1,
            2,
        ))));
        assert_eq!(
            describe(
                &fixture
                    .adapters
                    .observe_completion(&request, &accepted, &completion())
                    .await
            ),
            "pending"
        );
    }

    fixture.answer(Current::Proposal(with_review_status(decided(
        proposal("submitted", 1, 4),
        "approved",
    ))));
    assert_eq!(
        describe(
            &fixture
                .adapters
                .observe_completion(&request, &accepted, &completion())
                .await
        ),
        "pending"
    );

    fixture.answer(Current::Proposal(with_review_status(decided(
        proposal("applied", 1, 5),
        "approved",
    ))));
    assert_eq!(
        describe(
            &fixture
                .adapters
                .observe_completion(&request, &accepted, &completion())
                .await
        ),
        "settled \"applied\""
    );

    let requests = fixture.server.received_requests().await.unwrap();
    assert!(requests.iter().all(|request| request.method == "GET"));
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == GET)
            .count(),
        4
    );
    assert!(requests
        .iter()
        .all(|request| request.url.path() != REVIEW_STATUS));
    fixture.issuer.stop().await;
}

#[tokio::test]
async fn a_settled_follow_carries_the_decision_and_the_disclosed_input() {
    let fixture = Fixture::start().await;
    fixture.answer(Current::Proposal(decided(
        proposal("rejected", 1, 4),
        "rejected",
    )));
    let request = command(Operation::SubmitProposal, json!({}), None);
    match fixture
        .adapters
        .observe_completion(&request, &receipt("submitted", 1), &completion())
        .await
    {
        CompletionObservation::Followed { read, .. }
            if matches!(*read, CompletionObservation::Settled(_)) =>
        {
            let CompletionObservation::Settled(value) = *read else {
                unreachable!()
            };
            assert_eq!(
                value,
                json!({"outcome":"rejected", "proposalId":ID, "submissionVersion":1,
                "actionRevision":FINGERPRINT,
                "decision":{"status":"rejected", "decidedAt":"2026-09-19T00:01:00.000001Z",
                    "publicReason":"Synthetic public reason."},
                "input":{"label":"Original"}})
            )
        }
        read => panic!("a rejected Proposal settles, got {}", describe(&read)),
    }
    fixture.issuer.stop().await;
}

fn seen(state: &str, turn: &str, refusal: Option<&str>) -> ProposalObservation {
    ProposalObservation {
        state: state.into(),
        turn: Some(turn.into()),
        submission_version: 1,
        handoff_refusal: refusal.map(Into::into),
    }
}

/// Every read BReg answers records what the Proposal showed, so the wait can
/// keep it; a read BReg refuses or conceals records nothing.
#[tokio::test]
async fn each_answered_follow_read_records_what_the_proposal_showed() {
    let fixture = Fixture::start().await;
    let refused_handoff = {
        let mut value = proposal("submitted", 1, 3);
        value["handoffRefusal"] = json!({"code":"review.initiator-required"});
        value
    };
    let cases: Vec<(Current, Operation, Option<ProposalObservation>, &str)> = vec![
        (
            Current::Proposal(proposal("submitted", 1, 3)),
            Operation::ReadProposal,
            Some(seen("submitted", "official", None)),
            "pending",
        ),
        (
            Current::Proposal(refused_handoff.clone()),
            Operation::ReadProposal,
            Some(seen(
                "submitted",
                "official",
                Some("review.initiator-required"),
            )),
            "pending",
        ),
        (
            Current::Proposal(refused_handoff),
            Operation::SubmitProposal,
            Some(seen(
                "submitted",
                "official",
                Some("review.initiator-required"),
            )),
            "hold proposal-handoff-refused",
        ),
        (
            Current::Proposal(proposal("cancelled", 1, 4)),
            Operation::StartProposal,
            Some(seen("cancelled", "nobody", None)),
            "settled \"cancelled\"",
        ),
        (
            Current::Status(403),
            Operation::ReadProposal,
            None,
            "hold proposal-unreadable",
        ),
    ];
    for (current, operation, expected, meaning) in cases {
        fixture.answer(current);
        let request = command(operation, json!({}), None);
        let read = fixture
            .adapters
            .observe_completion(&request, &receipt("submitted", 1), &completion())
            .await;
        let recorded = match &read {
            CompletionObservation::Followed { proposal, .. } => Some(proposal.clone()),
            _ => None,
        };
        assert_eq!(recorded, expected, "{}", operation.as_str());
        assert_eq!(describe(&read), meaning, "{}", operation.as_str());
    }
    assert_eq!(
        serde_json::to_value(seen("submitted", "official", Some("review.refused"))).unwrap(),
        json!({"state":"submitted", "turn":"official", "submissionVersion":1,
            "handoffRefusal":"review.refused"})
    );
    fixture.issuer.stop().await;
}

#[tokio::test]
async fn proposal_get_uses_the_separate_metadata_budget_and_retains_its_business_body_limit() {
    let mut document = metadata();
    document["additionalDescriptions"] = json!(["m".repeat(40_000), "n".repeat(40_000)]);
    let fixture = Fixture::with_metadata(document).await;
    let read = command(Operation::ReadProposal, json!({"proposalId":ID}), None);
    assert_eq!(
        success(fixture.adapters.call(&read).await),
        receipt("draft", 1)
    );
    let mut oversized = proposal("draft", 1, 1);
    oversized["input"]["label"] = json!("x".repeat(65_536));
    fixture.answer(Current::Proposal(oversized));
    match fixture.adapters.call(&read).await {
        CallOutcome::Refused { code } => assert_eq!(code, "invalid-response"),
        _ => panic!("an oversized Proposal read is terminal and never enlarges its budget"),
    }
    assert!(fixture
        .server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .all(|request| request.method == "GET"));
    fixture.issuer.stop().await;
}

const PROPOSAL_FOLLOWS: [Operation; 3] = [
    Operation::ReadProposal,
    Operation::StartProposal,
    Operation::SubmitProposal,
];

async fn follow_first_version(fixture: &Fixture, operation: Operation) -> CompletionObservation {
    let (request, accepted) = match operation {
        Operation::ReadProposal => (
            command(operation, json!({"proposalId": ID}), None),
            receipt("submitted", 1),
        ),
        Operation::StartProposal => (
            command(operation, start_input(), Some(KEY)),
            receipt("draft", 1),
        ),
        Operation::SubmitProposal => (
            command(operation, start_input(), Some(KEY)),
            receipt("submitted", 1),
        ),
        _ => unreachable!("only Proposal follows"),
    };
    fixture
        .adapters
        .observe_completion(&request, &accepted, &completion())
        .await
}

fn submitted_status(version: u32, turn: &str, status: &str, application_status: Value) -> Value {
    let mut document = proposal("submitted", version, 3);
    document["turn"] = json!(turn);
    document["status"] = json!(status);
    document["applicationStatus"] = application_status;
    document
}

fn package_blocked(version: u32) -> Value {
    let mut document = app_blocked(version, "party", "package-changed", "rebase", false);
    document["blockedReason"] = json!("package-changed");
    document
}

fn app_blocked(version: u32, turn: &str, reason: &str, recovery: &str, automatic: bool) -> Value {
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
    let stage = if turn == "party" {
        "awaiting-party"
    } else {
        "approved"
    };
    submitted_status(version, turn, stage, status)
}

fn retry_progress(version: u32, turn: &str, state: &str, reason: &str) -> Value {
    let stage = if state == "applying" {
        "processing"
    } else {
        "approved"
    };
    decided(
        submitted_status(
            version,
            turn,
            stage,
            json!({
                "mode": "automatic",
                "state": state,
                "reason": reason,
                "recovery": "retry",
                "automaticRetry": {"scheduled": true, "attempts": 1, "maximumAttempts": 3}
            }),
        ),
        "approved",
    )
}

/// A Proposal whose only block signal is its reason, as BReg serves one whose
/// review ended unasked: the application still awaits a review.
fn reason_blocked(turn: &str, reason: &str) -> Value {
    let stage = if turn == "party" {
        "awaiting-party"
    } else {
        "in-review"
    };
    let mut document = submitted_status(
        1,
        turn,
        stage,
        json!({"mode": "manual", "state": "awaiting-review"}),
    );
    document["blockedReason"] = json!(reason);
    document
}

/// A block is nobody's decision. Whoever acts next, and whether or not this
/// release knows the reason, a run that submitted the Proposal and a run that
/// only follows it both hold, and neither settles as `returned`.
#[tokio::test]
async fn every_blocked_reason_holds_a_submitting_and_a_following_run() {
    let fixture = Fixture::start().await;
    let initial = command(Operation::ReadProposal, json!({"proposalId": ID}), None);
    for (reason, expected) in [
        ("package-changed", "proposal-package-changed"),
        ("review-ended", "proposal-application-blocked"),
        ("a-later-reason", "proposal-application-blocked"),
    ] {
        for turn in ["party", "official"] {
            fixture.answer(Current::Proposal(reason_blocked(turn, reason)));
            assert!(
                matches!(
                    fixture.adapters.call(&initial).await,
                    CallOutcome::Refused { code } if code == expected
                ),
                "{reason} on turn {turn}: initial read"
            );
            for operation in PROPOSAL_FOLLOWS {
                let CompletionObservation::Followed { read, .. } =
                    follow_first_version(&fixture, operation).await
                else {
                    panic!("{reason} on turn {turn}: {operation:?} observed nothing");
                };
                assert_eq!(
                    describe(read.as_ref()),
                    format!("hold {expected}"),
                    "{reason} on turn {turn}: {operation:?}"
                );
            }
        }
    }
    fixture.issuer.stop().await;
}

#[tokio::test]
async fn blocked_proposal_reads_and_observations_preserve_contract_payloads() {
    use registry_breg_client::{
        BRegProposal, BRegProposalApplicationReason, BRegProposalApplicationState,
    };

    let fixture = Fixture::start().await;
    let initial = command(Operation::ReadProposal, json!({"proposalId": ID}), None);

    for (case, document, version, marker, reason, expected_code) in [
        (
            "package-changed marker",
            package_blocked(1),
            1_u32,
            Some("package-changed"),
            BRegProposalApplicationReason::PackageChanged,
            "proposal-package-changed",
        ),
        (
            "package-changed status only v2",
            app_blocked(2, "party", "package-changed", "rebase", false),
            2_u32,
            None,
            BRegProposalApplicationReason::PackageChanged,
            "proposal-package-changed",
        ),
        (
            "application-refused manual",
            app_blocked(1, "party", "application-refused", "revise", false),
            1_u32,
            None,
            BRegProposalApplicationReason::ApplicationRefused,
            "proposal-application-blocked",
        ),
        (
            "attempts-exhausted automatic v2",
            app_blocked(2, "party", "attempts-exhausted", "correct-input", true),
            2_u32,
            None,
            BRegProposalApplicationReason::AttemptsExhausted,
            "proposal-application-blocked",
        ),
    ] {
        let parsed = BRegProposal::from_slice(&serde_json::to_vec(&document).unwrap())
            .unwrap_or_else(|_| panic!("{case}: client refused fixture"));
        assert_eq!(parsed.blocked_reason(), marker, "{case}");
        assert_eq!(
            parsed.application_status().map(|s| (s.state, s.reason)),
            Some((BRegProposalApplicationState::Blocked, Some(reason))),
            "{case}"
        );
        fixture.answer(Current::Proposal(document));
        for caller in [AttemptCaller::Service, party_lease(1)] {
            assert!(
                matches!(
                    fixture
                        .adapters
                        .call_attempt_as(&initial, None, false, caller)
                        .await,
                    CallOutcome::Refused { code } if code == expected_code
                ),
                "{case}: initial read must hold with {expected_code}"
            );
        }
        let expected_obs = ProposalObservation {
            state: "submitted".into(),
            turn: Some("party".into()),
            submission_version: u64::from(version),
            handoff_refusal: None,
        };
        for operation in PROPOSAL_FOLLOWS {
            let CompletionObservation::Followed {
                proposal: observed,
                read,
            } = follow_first_version(&fixture, operation).await
            else {
                panic!("{case}: missing observation for {operation:?}");
            };
            assert_eq!(observed, expected_obs, "{case}: {operation:?}");
            assert!(
                matches!(read.as_ref(), CompletionObservation::Hold { code } if code == expected_code),
                "{case}: expected {expected_code} for {operation:?}, got {}",
                describe(read.as_ref())
            );
        }
    }

    // Active scheduled retries succeed on initial read and preserve observation.
    let retry_doc = retry_progress(1, "nobody", "pending", "dependency-outage");
    assert!(BRegProposal::from_slice(&serde_json::to_vec(&retry_doc).unwrap()).is_ok());
    fixture.answer(Current::Proposal(retry_doc));
    assert!(matches!(
        fixture.adapters.call(&initial).await,
        CallOutcome::Success(value) if value == receipt("submitted", 1)
    ));
    let CompletionObservation::Followed {
        proposal: observed,
        read,
    } = follow_first_version(&fixture, Operation::StartProposal).await
    else {
        panic!("pending retry: missing observation");
    };
    assert_eq!(observed, seen("submitted", "nobody", None));
    assert!(matches!(
        read.as_ref(),
        CompletionObservation::Pending { retry_after: None }
    ));

    // Real human changes-requested return preserves its disclosed decision payload.
    let mut changes_requested = proposal("submitted", 1, 3);
    changes_requested["turn"] = json!("party");
    changes_requested["status"] = json!("awaiting-party");
    let changes_requested = decided(changes_requested, "changes-requested");
    let expected_returned = json!({
        "outcome": "returned",
        "proposalId": ID,
        "submissionVersion": 1,
        "actionRevision": FINGERPRINT,
        "decision": changes_requested["decision"].clone(),
        "input": {"label": "Original"}
    });
    fixture.answer(Current::Proposal(changes_requested));
    assert!(matches!(
        fixture.adapters.call(&initial).await,
        CallOutcome::Success(value) if value == receipt("submitted", 1)
    ));
    let CompletionObservation::Followed {
        proposal: observed,
        read,
    } = follow_first_version(&fixture, Operation::SubmitProposal).await
    else {
        panic!("changes-requested: missing observation");
    };
    assert_eq!(observed, seen("submitted", "party", None));
    assert!(matches!(
        read.as_ref(),
        CompletionObservation::Settled(value) if value == &expected_returned
    ));

    for (outcome, document) in [
        ("applied", decided(proposal("applied", 1, 4), "approved")),
        ("rejected", decided(proposal("rejected", 1, 4), "rejected")),
        ("cancelled", proposal("cancelled", 1, 4)),
    ] {
        fixture.answer(Current::Proposal(document));
        assert!(
            matches!(
                fixture.adapters.call(&initial).await,
                CallOutcome::Success(value) if value == receipt(outcome, 1)
            ),
            "initial read for terminal {outcome}"
        );
    }

    let mut malformed = package_blocked(1);
    malformed["blockedReason"] = json!("Unknown block");
    assert!(BRegProposal::from_slice(&serde_json::to_vec(&malformed).unwrap()).is_err());
    fixture.answer(Current::Proposal(malformed));
    for caller in [AttemptCaller::Service, party_lease(1)] {
        assert!(matches!(
            fixture
                .adapters
                .call_attempt_as(&initial, None, false, caller)
                .await,
            CallOutcome::Refused { code } if code == "invalid-response"
        ));
    }
    fixture.issuer.stop().await;
}
