// SPDX-License-Identifier: Apache-2.0
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
    Router,
};
use registry_coordinator_client::{
    BearerToken, Checked, CoordinatorClient, CoordinatorClientConfig, CoordinatorClientError,
    CoordinatorReason, CoordinatorReasonCode, DateTime, ExpectedCancel, ExpectedRetry,
    OperatorReference, ProposalTurn, RanOut, ReminderState, ResolvedBy, RunCountQuery,
    RunListOrder, RunListQuery, RunListState, StartRunRequest, Utc, Uuid,
};
use serde_json::{json, Value};
use tokio::task::JoinHandle;
use url::Url;

const RUN: &str = "7e367d42-b001-4d44-b94c-9447bfa182aa";
const PROBLEM_MEDIA: &str = "application/problem+json";
const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

fn status() -> Value {
    json!({"runId":RUN,"workflow":"nursing-notice","workflowRevision":"sha256:0000000000000000000000000000000000000000000000000000000000000000","bindingDigest":"sha256:binding","step":"notify","stepLabel":"Notify the applicant","state":"running","outcome":null,"output":null,"failureCode":null,"failurePath":null,"admittedAt":"2026-10-10T12:00:00Z","deadlineAt":"2026-10-10T12:05:00Z","nextDueAt":null,"uncertain":false,"restoreReviewRequired":false,"cancelRequested":false,"authoredCancelRequested":false,"office":null,"revisionFinding":null,"followUpResolvedBy":null,"stoppedAt":null,"workflowLabel":null,"officeLabel":null,"followUpRecordedAt":null,"caseReference":null})
}
fn inspection() -> Value {
    json!({"run":status(),"effects":[],"waits":[],"steps":[{"step":"notify","state":"unknown","generation":1,"attempt":1,"nextDueAt":null,"leaseExpiresAt":null,"commandPrepared":true,"uncertain":true,"receiptExpired":false,"failureCode":"response-lost","failurePath":null}],"recovery":{"retryAllowed":true,"retryAuthorized":true,"reason":null,"operation":{"id":"submit-message","version":1,"product":"messaging","effect":"mutation","keyRequirement":"required","requiresPreparation":false,"recovery":"same-command-and-receipt","readReceipt":true}}})
}
fn inspection_with_work() -> Value {
    let mut data = inspection();
    data["recovery"] = json!({
        "retryAllowed":false, "retryAuthorized":false, "reason":"mutation-uncertain", "nextAction":"reconcile",
        "connection":"applications",
        "operation":{
            "id":"breg.invoke-action/v1", "version":1, "product":"breg", "effect":"mutation",
            "keyRequirement":"required", "requiresPreparation":true, "recovery":"same-command",
            "readReceipt":false
        }
    });
    data["followUp"] = json!({
        "office":"permits", "work":"Check the outstanding request",
        "resolution":"source-confirmation-required", "recordedAt":"2026-10-10T12:01:00Z",
        "continuation":"f176a38a-4aeb-42b5-a014-92c46c23d6e0", "noticeRequired":true,
        "requestLink":"https://example.org/requests/1", "resolvedAt":null
    });
    data["reminders"] = json!([
        {"step":"notify","visit":1,"state":"unknown","recordedAt":"2026-10-10T12:00:00Z"},
        {"step":"notify","visit":2,"state":"accepted","recordedAt":"2026-10-10T12:00:30Z"}
    ]);
    data
}

/// The run limit ended a withdrawal that Casework never confirmed.
#[test]
fn an_unconfirmed_withdrawal_is_an_unknown_effect_of_an_uncertain_step() {
    use registry_coordinator_client::{EffectState, RunInspection};
    let mut ended = inspection();
    for (at, value) in [
        ("/run/state", json!("expired")),
        ("/run/failureCode", json!("withdrawal-unconfirmed")),
        ("/steps/0/state", json!("expired")),
        ("/steps/0/failureCode", json!("withdrawal-unconfirmed")),
        ("/recovery/retryAllowed", json!(false)),
        ("/recovery/reason", json!("deadline-reached")),
    ] {
        *ended.pointer_mut(at).unwrap() = value;
    }
    ended["effects"] = json!([{
        "step":"notify", "state":"unknown", "operationRevision":ended["run"]["workflowRevision"],
        "operation":ended["recovery"]["operation"]
    }]);
    ended["followUp"] = json!({
        "office":"permits", "work":"Find out whether the request is closed",
        "resolution":"recorded-reference", "recordedAt":"2026-10-10T12:05:00Z",
        "resolvedAt":null, "requestMayBeOpen":true
    });
    let read: RunInspection = serde_json::from_value(ended.clone()).unwrap();
    assert_eq!(read.effects[0].state, EffectState::Unknown);
    assert_eq!(serde_json::to_value(read).unwrap(), ended);

    // Released clients refuse an unknown effect of a step that is settled, so
    // the service must never send one.
    ended["steps"][0]["uncertain"] = json!(false);
    assert!(serde_json::from_value::<RunInspection>(ended).is_err());
}

#[test]
fn inspection_preserves_each_reminder_and_the_offices_independent_work() {
    use registry_coordinator_client::RunInspection;
    let mut ordinary = inspection_with_work();
    let work = ordinary["followUp"].as_object_mut().unwrap();
    work.remove("continuation");
    work.remove("noticeRequired");
    let mut notice_only = ordinary.clone();
    notice_only["followUp"]["noticeRequired"] = json!(true);
    let mut linked = inspection_with_work();
    linked["followUp"]["noticeRequired"] = json!(false);
    let mut unconfirmed = ordinary.clone();
    unconfirmed["followUp"]["requestMayBeOpen"] = json!(true);
    for original in [
        inspection(),
        ordinary,
        unconfirmed,
        notice_only,
        linked,
        inspection_with_work(),
    ] {
        let answer: RunInspection = serde_json::from_value(original.clone()).unwrap();
        let round_trip = serde_json::to_value(answer).unwrap();
        for key in ["reminders", "followUp", "recovery"] {
            assert_eq!(original.get(key), round_trip.get(key), "{key}");
        }
    }
    for (key, bad) in [
        ("/reminders/0/state", json!("delivered")),
        ("/reminders/0/visit", json!(0)),
        ("/reminders/0/visit", json!(257)),
        ("/reminders/0/visit", json!(2)),
        ("/followUp/resolution", json!("automatic")),
        ("/followUp/continuation", json!(null)),
        ("/followUp/continuation", json!("invalid")),
        ("/followUp/continuation", json!(Uuid::nil())),
        ("/followUp/noticeRequired", json!(null)),
        ("/followUp/noticeRequired", json!("true")),
        ("/followUp/requestMayBeOpen", json!(null)),
        ("/followUp/requestMayBeOpen", json!("true")),
        ("/recovery/nextAction", json!(null)),
        ("/recovery/nextAction", json!("resend")),
    ] {
        let mut data = inspection_with_work();
        data["followUp"]["requestMayBeOpen"] = json!(true);
        *data.pointer_mut(key).unwrap() = bad;
        assert!(
            serde_json::from_value::<RunInspection>(data).is_err(),
            "{key}"
        );
    }
    let mut missing = inspection_with_work();
    missing["followUp"]
        .as_object_mut()
        .unwrap()
        .remove("resolvedAt");
    assert!(serde_json::from_value::<RunInspection>(missing).is_err());
}

type Seen = Arc<Mutex<Vec<(Method, String, Option<String>, Bytes)>>>;
type Reply = (u16, String, String);
#[derive(Clone)]
struct Fixture {
    seen: Seen,
    reply: Arc<Mutex<Reply>>,
    script: Arc<Mutex<VecDeque<Reply>>>,
    /// The header of each search for a case.
    searched: Arc<Mutex<Vec<String>>>,
    wait: Duration,
}
async fn handle(
    State(f): State<Fixture>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    assert_eq!(
        headers.get("authorization").unwrap(),
        "Bearer fixture-token"
    );
    f.seen.lock().unwrap().push((
        method,
        uri.path_and_query().map_or("", |p| p.as_str()).to_string(),
        headers
            .get("idempotency-key")
            .map(|v| v.to_str().unwrap().to_string()),
        body,
    ));
    for value in headers.get_all("registry-case-reference") {
        let value = value.to_str().unwrap().to_owned();
        f.searched.lock().unwrap().push(value);
    }
    tokio::time::sleep(f.wait).await;
    let scripted = f.script.lock().unwrap().pop_front();
    let (status, media, body) = scripted.unwrap_or_else(|| f.reply.lock().unwrap().clone());
    (
        StatusCode::from_u16(status).unwrap(),
        [
            ("content-type", media),
            ("location", "/must-not-follow".to_string()),
            ("traceparent", TRACEPARENT.to_string()),
        ],
        body,
    )
}
struct Server {
    url: Url,
    fixture: Fixture,
    task: JoinHandle<()>,
}
impl Server {
    async fn new(value: Value) -> Self {
        Self::with_wait(value, Duration::ZERO).await
    }
    async fn with_wait(value: Value, wait: Duration) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "http://{}/deployment",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let fixture = Fixture {
            seen: Arc::default(),
            reply: Arc::new(Mutex::new((
                200,
                "application/json".into(),
                value.to_string(),
            ))),
            script: Arc::default(),
            searched: Arc::default(),
            wait,
        };
        let app = Router::new().fallback(handle).with_state(fixture.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { url, fixture, task }
    }
    fn client(&self) -> CoordinatorClient {
        CoordinatorClient::new(CoordinatorClientConfig::new_without_peer_policy(
            self.url.clone(),
        ))
        .unwrap()
    }
    fn answer(&self, code: u16, media: &str, bytes: &str) {
        *self.fixture.reply.lock().unwrap() = (code, media.into(), bytes.into());
    }
    /// Answer the next requests with these replies, in order, before falling
    /// back to the standing answer.
    fn script(&self, replies: &[(u16, &str)]) {
        let mut script = self.fixture.script.lock().unwrap();
        for (code, bytes) in replies {
            let media = if *code == 200 {
                "application/json"
            } else {
                PROBLEM_MEDIA
            };
            script.push_back((*code, media.into(), (*bytes).into()));
        }
    }
    fn client_with_retries(&self, retries: u8) -> CoordinatorClient {
        CoordinatorClient::new(
            CoordinatorClientConfig::new_without_peer_policy(self.url.clone())
                .with_maximum_mutation_retries(retries),
        )
        .unwrap()
    }
    fn count(&self) -> usize {
        self.fixture.seen.lock().unwrap().len()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
fn token() -> BearerToken {
    BearerToken::new("fixture-token".to_string()).unwrap()
}
fn reason(code: CoordinatorReasonCode) -> CoordinatorReason {
    CoordinatorReason {
        reason_code: code,
        operator_reference: None,
    }
}
fn referenced_reason(code: CoordinatorReasonCode, reference: &str) -> CoordinatorReason {
    CoordinatorReason {
        reason_code: code,
        operator_reference: Some(OperatorReference::parse(reference).unwrap()),
    }
}
fn request() -> StartRunRequest {
    StartRunRequest {
        workflow: "nursing-notice".into(),
        workflow_revision: format!("sha256:{}", "0".repeat(64)),
        input: json!({"requestId":"one", "values":[null,true,23]}),
    }
}

async fn run_status_answers(
    server: &Server,
    run: Value,
    run_id: Uuid,
) -> Vec<(&'static str, Result<String, CoordinatorClientError>)> {
    let client = server.client();
    server.answer(200, "application/json", &run.to_string());
    let mut answers = vec![
        (
            "start",
            client
                .start(&token(), "original-admission", &request())
                .await
                .map(|answer| answer.value.state),
        ),
        (
            "status",
            client
                .status(&token(), run_id)
                .await
                .map(|answer| answer.value.state),
        ),
    ];
    // The runtime marks every run its cancellation stops.
    let mut cancelled = run.clone();
    cancelled["cancelRequested"] = json!(true);
    server.answer(200, "application/json", &cancelled.to_string());
    answers.push((
        "cancel",
        client
            .cancel(
                &token(),
                run_id,
                &reason(CoordinatorReasonCode::RequestWithdrawn),
            )
            .await
            .map(|answer| answer.value.state),
    ));
    let mut inspected = inspection();
    inspected["run"] = run.clone();
    server.answer(200, "application/json", &inspected.to_string());
    answers.push((
        "inspect",
        client
            .inspect(&token(), run_id)
            .await
            .map(|answer| answer.value.run.state),
    ));
    answers.push((
        "reconcile",
        client
            .reconcile(
                &token(),
                run_id,
                &reason(CoordinatorReasonCode::ResponseLost),
            )
            .await
            .map(|answer| answer.value.run.state),
    ));
    server.answer(200, "application/json", &json!({"runs":[run]}).to_string());
    answers.push((
        "list",
        client
            .list(&token(), 1)
            .await
            .map(|mut answer| answer.value.runs.remove(0).state),
    ));
    answers.push((
        "list_page",
        client
            .list_page(&token(), &RunListQuery::new(1))
            .await
            .map(|mut answer| answer.value.runs.remove(0).state),
    ));
    answers
}

#[tokio::test]
async fn every_run_status_response_rejects_unknown_effective_states() {
    let server = Server::new(status()).await;
    for state in [
        json!("pending"),
        json!("waiting"),
        json!("Running"),
        json!(""),
        json!("protected-state-canary"),
        Value::Null,
        json!(1),
        json!({"running": null}),
    ] {
        let before = server.count();
        let mut run = status();
        run["state"] = state.clone();
        let invalid_answers: Vec<_> =
            run_status_answers(&server, run, Uuid::parse_str(RUN).unwrap())
                .await
                .into_iter()
                .filter_map(|(operation, answer)| {
                    (!matches!(
                        answer,
                        Err(CoordinatorClientError::Protocol {
                            status: 200,
                            failure: registry_coordinator_client::CoordinatorProtocolFailure::Body
                        })
                    ))
                    .then_some(operation)
                })
                .collect();
        assert!(
            invalid_answers.is_empty(),
            "state {state}: responses accepted by {invalid_answers:?}"
        );
        assert_eq!(server.count(), before + 7, "each operation sends once");
    }
}

#[tokio::test]
async fn every_run_status_response_preserves_each_closed_effective_state() {
    let server = Server::new(status()).await;
    for state in [
        "running",
        "finished",
        "failed",
        "cancelled",
        "cancelled-after-effect",
        "expired",
        "attention",
        "cancel-requested",
    ] {
        let before = server.count();
        let mut run = status();
        run["state"] = json!(state);
        if state == "finished" {
            run["outcome"] = json!("completed");
        }
        for (operation, answer) in
            run_status_answers(&server, run, Uuid::parse_str(RUN).unwrap()).await
        {
            assert_eq!(
                answer.unwrap_or_else(|_| panic!("{operation} refused {state}")),
                state
            );
        }
        assert_eq!(server.count(), before + 7, "each operation sends once");
    }
}

#[tokio::test]
async fn every_run_response_rejects_a_nil_identity_without_resending() {
    let server = Server::new(status()).await;
    let mut run = status();
    run["runId"] = json!(Uuid::nil());
    // Request the same nil identity so correlation alone cannot reject it.
    for (operation, answer) in run_status_answers(&server, run, Uuid::nil()).await {
        let error = answer
            .err()
            .unwrap_or_else(|| panic!("{operation} accepted nil"));
        assert!(
            matches!(
                error,
                CoordinatorClientError::Protocol {
                    status: 200,
                    failure: registry_coordinator_client::CoordinatorProtocolFailure::Body,
                }
            ),
            "{operation}: {error:?}"
        );
        assert!(error.is_outcome_unknown(), "{operation}");
    }
    server.answer(
        200,
        "application/json",
        &json!({"runId":Uuid::nil(),"status":"retry-scheduled"}).to_string(),
    );
    let error = server
        .client()
        .retry_same(
            &token(),
            Uuid::nil(),
            &reason(CoordinatorReasonCode::ResponseLost),
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error,
        CoordinatorClientError::Protocol {
            status: 200,
            failure: registry_coordinator_client::CoordinatorProtocolFailure::Body,
        }
    ));
    assert!(error.is_outcome_unknown());
    assert_eq!(server.count(), 8, "each operation sends once");
}

#[tokio::test]
async fn every_run_status_response_preserves_nonnil_uuid_versions_and_spellings() {
    let server = Server::new(status()).await;
    for spelling in [
        "00000000-0000-0000-0000-000000000001",
        "f47ac10b-58cc-11cf-a447-001122334455",
        "F47AC10B-58CC-11CF-A447-001122334455",
        "f47ac10b58cc11cfa447001122334455",
        "{f47ac10b-58cc-11cf-a447-001122334455}",
        "urn:uuid:f47ac10b-58cc-11cf-a447-001122334455",
    ] {
        let id = Uuid::parse_str(spelling).unwrap();
        let mut run = status();
        run["runId"] = json!(spelling);
        let before = server.count();
        for (operation, answer) in run_status_answers(&server, run, id).await {
            assert_eq!(
                answer.unwrap_or_else(|_| panic!("{operation} refused nonnil")),
                "running"
            );
        }
        assert_eq!(server.count(), before + 7);
    }
}

#[tokio::test]
async fn every_run_status_response_requires_a_deadline_after_admission() {
    let server = Server::new(status()).await;
    for (admitted, deadline, valid) in [
        ("2026-10-10T12:00:00Z", "2026-10-10T12:00:00Z", false),
        ("2026-10-10T12:00:00Z", "2026-10-10T11:59:59Z", false),
        ("2026-10-10T12:00:00Z", "2026-10-10T19:00:00+07:00", false),
        ("2026-10-10T12:00:00Z", "2026-10-10T18:59:59+07:00", false),
        // Historical admissions remain readable, including exact start replay.
        ("2000-01-01T00:00:00Z", "2000-01-01T00:00:01Z", true),
        (
            "2026-10-10T12:00:00.000001Z",
            "2026-10-10T12:00:01.000001Z",
            true,
        ),
        ("2026-10-10T12:00:00Z", "2026-10-10T19:00:01+07:00", true),
    ] {
        let before = server.count();
        let mut run = status();
        run["admittedAt"] = json!(admitted);
        run["deadlineAt"] = json!(deadline);
        for (operation, answer) in
            run_status_answers(&server, run, Uuid::parse_str(RUN).unwrap()).await
        {
            if valid {
                assert_eq!(
                    answer.unwrap_or_else(|_| panic!("{operation} refused valid chronology")),
                    "running"
                );
            } else {
                let error = answer
                    .err()
                    .unwrap_or_else(|| panic!("{operation} accepted impossible chronology"));
                assert!(
                    matches!(
                        error,
                        CoordinatorClientError::Protocol {
                            status: 200,
                            failure: registry_coordinator_client::CoordinatorProtocolFailure::Body,
                        }
                    ),
                    "{operation}: {error:?}"
                );
                assert!(error.is_outcome_unknown(), "{operation}");
                assert!(!format!("{error:?}").contains(admitted));
            }
        }
        assert_eq!(server.count(), before + 7, "each operation sends once");
    }
}

#[tokio::test]
async fn run_status_requires_coherent_terminal_evidence_and_preserves_restore_review() {
    let server = Server::new(status()).await;
    let mut cases = vec![
        ("finished", Some("completed"), Value::Null, false, true),
        (
            "finished",
            Some("completed"),
            json!({"accepted": true}),
            false,
            true,
        ),
        ("finished", Some("completed"), json!(false), false, true),
        ("finished", None, Value::Null, false, false),
        (
            "finished",
            None,
            json!({"value": "output-canary"}),
            false,
            false,
        ),
        // A leased pure Finish can commit after the operator sets restore hold.
        (
            "attention",
            Some("completed"),
            json!({"accepted": true}),
            true,
            true,
        ),
        ("attention", Some("completed"), Value::Null, true, true),
        ("attention", None, Value::Null, true, true),
        (
            "attention",
            None,
            json!({"value": "output-canary"}),
            true,
            false,
        ),
        ("running", Some("outcome-canary"), Value::Null, true, false),
    ];
    for state in [
        "running",
        "failed",
        "cancelled",
        "cancelled-after-effect",
        "expired",
        "attention",
        "cancel-requested",
    ] {
        cases.push((state, None, Value::Null, false, true));
        cases.push((state, Some("outcome-canary"), Value::Null, false, false));
        cases.push((state, None, json!({"value": "output-canary"}), false, false));
    }
    let mut accepted = Vec::new();
    for (state, outcome, output, restore, valid) in cases {
        let before = server.count();
        let mut run = status();
        run["state"] = json!(state);
        run["outcome"] = json!(outcome);
        run["output"] = output;
        run["restoreReviewRequired"] = json!(restore);
        for (operation, answer) in
            run_status_answers(&server, run, Uuid::parse_str(RUN).unwrap()).await
        {
            if valid {
                assert_eq!(
                    answer.unwrap_or_else(|_| panic!("{operation} refused {state}")),
                    state
                );
            } else {
                match answer {
                    Ok(_) => accepted.push(format!("{operation}:{state}:{outcome:?}:{restore}")),
                    Err(error) => {
                        assert!(
                            matches!(error, CoordinatorClientError::Protocol {
                            status: 200,
                            failure: registry_coordinator_client::CoordinatorProtocolFailure::Body,
                        }),
                            "{operation}: {error:?}"
                        );
                        assert!(error.is_outcome_unknown(), "{operation}");
                        for canary in ["outcome-canary", "output-canary"] {
                            assert!(!format!("{error:?}").contains(canary));
                        }
                    }
                }
            }
        }
        assert_eq!(server.count(), before + 7, "each operation sends once");
    }
    // Finished results may have authored null output, or output erased by retention.
    let mut retained = status();
    retained["state"] = json!("finished");
    retained["outcome"] = json!("completed");
    retained.as_object_mut().unwrap().remove("output");
    for (operation, answer) in run_status_answers(&server, retained, RUN.parse().unwrap()).await {
        assert_eq!(
            answer.unwrap_or_else(|_| panic!("{operation} refused retained outcome")),
            "finished"
        );
    }
    assert!(
        accepted.is_empty(),
        "incoherent terminal evidence accepted by {accepted:?}"
    );
}

#[tokio::test]
async fn run_and_step_failure_paths_reject_invalid_pointers_without_resending() {
    let server = Server::new(status()).await;
    let client = server.client();
    let id = Uuid::parse_str(RUN).unwrap();
    let mut accepted = Vec::new();
    for path in ["protected-field-canary", "#/field", "/~", "/~2", "/x~0~"] {
        let before = server.count();
        let mut run = status();
        run["failurePath"] = json!(path);
        let mut answers = run_status_answers(&server, run, id).await;
        let mut document = inspection();
        document["steps"][0]["failurePath"] = json!(path);
        server.answer(200, "application/json", &document.to_string());
        answers.push((
            "inspect step",
            client
                .inspect(&token(), id)
                .await
                .map(|answer| answer.value.run.state),
        ));
        answers.push((
            "reconcile step",
            client
                .reconcile(&token(), id, &reason(CoordinatorReasonCode::ResponseLost))
                .await
                .map(|answer| answer.value.run.state),
        ));
        for (operation, answer) in answers {
            match answer {
                Ok(_) => accepted.push(operation),
                Err(error) => {
                    assert!(
                        matches!(
                            error,
                            CoordinatorClientError::Protocol {
                                status: 200,
                                failure:
                                    registry_coordinator_client::CoordinatorProtocolFailure::Body,
                            }
                        ),
                        "{operation}: {error:?}"
                    );
                    assert!(error.is_outcome_unknown(), "{operation}");
                    assert!(!format!("{error:?}").contains(path));
                }
            }
        }
        assert_eq!(server.count(), before + 9, "each operation sends once");
    }
    assert!(
        accepted.is_empty(),
        "malformed pointers accepted by {accepted:?}"
    );
}

#[tokio::test]
async fn inspection_and_reconciliation_require_one_consistent_recovery_decision() {
    let server = Server::new(inspection()).await;
    let client = server.client();
    let id = Uuid::parse_str(RUN).unwrap();
    for block_code in [
        "not-recoverable",
        "deadline-reached",
        "receipt-expired",
        "binding-changed",
        "other-binding-live",
        "snapshot-incompatible",
        "cancelled",
        "restore-hold",
        "restore-review-required",
        "payload-erased",
        "evaluation-uncertain",
        "mutation-uncertain",
    ] {
        for operation_present in [false, true] {
            for (allowed, block_reason, valid) in [
                (true, Value::Null, true),
                (false, json!(block_code), true),
                (true, json!(block_code), false),
                (false, Value::Null, false),
            ] {
                let mut document = inspection();
                document["recovery"]["retryAllowed"] = json!(allowed);
                document["recovery"]["reason"] = block_reason;
                if !operation_present {
                    document["recovery"]
                        .as_object_mut()
                        .unwrap()
                        .remove("operation");
                }
                server.answer(200, "application/json", &document.to_string());
                let before = server.count();
                for answer in [
                    client.inspect(&token(), id).await,
                    client
                        .reconcile(&token(), id, &reason(CoordinatorReasonCode::ResponseLost))
                        .await,
                ] {
                    if valid {
                        assert_eq!(
                            serde_json::to_value(answer.unwrap().value).unwrap(),
                            document
                        );
                    } else {
                        let error = answer.err().expect("contradictory decision accepted");
                        assert!(matches!(
                            error,
                            CoordinatorClientError::Protocol {
                                status: 200,
                                failure:
                                    registry_coordinator_client::CoordinatorProtocolFailure::Body,
                            }
                        ));
                        assert!(error.is_outcome_unknown());
                    }
                }
                assert_eq!(server.count(), before + 2, "each operation sends once");
            }
        }
    }
}

#[tokio::test]
async fn inspection_preserves_optional_retry_authority_and_refuses_null() {
    let server = Server::new(inspection()).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();

    for (member, expected) in [
        (None, None),
        (Some(json!(false)), Some(false)),
        (Some(json!(true)), Some(true)),
    ] {
        let mut document = inspection();
        match member {
            Some(member) => document["recovery"]["retryAuthorized"] = member,
            None => {
                document["recovery"]
                    .as_object_mut()
                    .unwrap()
                    .remove("retryAuthorized");
            }
        }
        server.answer(200, "application/json", &document.to_string());
        let answer = client.inspect(&token(), run).await.unwrap();
        assert_eq!(answer.value.recovery.retry_authorized, expected);
        assert_eq!(
            serde_json::to_value(answer.value).unwrap()["recovery"]
                .get("retryAuthorized")
                .cloned(),
            expected.map(Value::Bool)
        );
    }

    let mut document = inspection();
    let until = json!("2026-12-24T21:36:00Z");
    document["recovery"]["repeatableUntil"] = until.clone();
    server.answer(200, "application/json", &document.to_string());
    let answer = client.inspect(&token(), run).await.unwrap();
    let told = serde_json::to_value(answer.value).unwrap();
    assert_eq!(told["recovery"]["repeatableUntil"], until);

    let mut document = inspection();
    document["recovery"]["retryAuthorized"] = Value::Null;
    server.answer(200, "application/json", &document.to_string());
    let error = client
        .inspect(&token(), run)
        .await
        .err()
        .expect("null retry authority was accepted");
    assert!(matches!(
        error,
        CoordinatorClientError::Protocol {
            status: 200,
            failure: registry_coordinator_client::CoordinatorProtocolFailure::Body,
        }
    ));
    assert_eq!(server.count(), 5);
}

fn effect(step: &str, state: &str) -> Value {
    json!({"step":step,"operation":inspection()["recovery"]["operation"],"operationRevision":format!("sha256:{}", "1".repeat(64)),"state":state})
}

fn wait(step: &str) -> Value {
    json!({"step":step,"acceptedStep":"send","completion":"reviewed","completionRevision":format!("sha256:{}", "2".repeat(64)),"timeoutAt":"2026-10-10T12:04:00Z","nextObservationAt":null,"notBefore":"2026-10-10T12:01:00Z","minimumIntervalSeconds":30,"observations":0,"observationLimit":4})
}

fn step(step: &str, state: &str, uncertain: bool) -> Value {
    json!({"step":step,"state":state,"generation":1,"attempt":1,"nextDueAt":null,"leaseExpiresAt":null,"commandPrepared":true,"uncertain":uncertain,"receiptExpired":false,"failureCode":null,"failurePath":null})
}

#[tokio::test]
async fn inspection_and_reconciliation_correlate_effects_and_waits_with_their_steps() {
    let server = Server::new(inspection()).await;
    let client = server.client();
    let id = Uuid::parse_str(RUN).unwrap();
    // The runtime reads one step row per (run, step) and builds each effect
    // and wait from those rows, in one repeatable-read transaction.
    let notify = inspection()["steps"][0].clone();
    let cases = [
        ("no evidence", json!([notify]), json!([]), json!([]), true),
        (
            "unknown effect on its uncertain step",
            json!([notify]),
            json!([effect("notify", "unknown")]),
            json!([]),
            true,
        ),
        (
            "accepted effect on its delivered step, wait on its own step",
            json!([
                step("send", "delivered", false),
                step("notify", "pending", false)
            ]),
            json!([effect("send", "accepted")]),
            json!([wait("notify")]),
            true,
        ),
        (
            "duplicate step",
            json!([notify, notify]),
            json!([]),
            json!([]),
            false,
        ),
        (
            "run step absent from steps",
            json!([step("send", "delivered", false)]),
            json!([]),
            json!([]),
            false,
        ),
        (
            "effect on an absent step",
            json!([notify]),
            json!([effect("other-run-step", "unknown")]),
            json!([]),
            false,
        ),
        (
            "duplicate effect",
            json!([notify]),
            json!([effect("notify", "unknown"), effect("notify", "unknown")]),
            json!([]),
            false,
        ),
        (
            "accepted effect on an undelivered step",
            json!([step("notify", "pending", false)]),
            json!([effect("notify", "accepted")]),
            json!([]),
            false,
        ),
        (
            "accepted effect on an uncertain step",
            json!([step("notify", "delivered", true)]),
            json!([effect("notify", "accepted")]),
            json!([]),
            false,
        ),
        (
            "unknown effect on a certain step",
            json!([step("notify", "delivered", false)]),
            json!([effect("notify", "unknown")]),
            json!([]),
            false,
        ),
        (
            "wait on an absent step",
            json!([notify]),
            json!([]),
            json!([wait("other-run-step")]),
            false,
        ),
        (
            "duplicate wait",
            json!([notify]),
            json!([]),
            json!([wait("notify"), wait("notify")]),
            false,
        ),
    ];
    let mut accepted = Vec::new();
    for (case, steps, effects, waits, valid) in cases {
        let mut document = inspection();
        document["steps"] = steps;
        document["effects"] = effects;
        document["waits"] = waits;
        server.answer(200, "application/json", &document.to_string());
        let before = server.count();
        for (operation, answer) in [
            ("inspect", client.inspect(&token(), id).await),
            (
                "reconcile",
                client
                    .reconcile(&token(), id, &reason(CoordinatorReasonCode::ResponseLost))
                    .await,
            ),
        ] {
            if valid {
                assert_eq!(
                    serde_json::to_value(
                        answer
                            .unwrap_or_else(|_| panic!("{operation} refused {case}"))
                            .value
                    )
                    .unwrap(),
                    document
                );
            } else {
                match answer {
                    Ok(_) => accepted.push(format!("{operation}: {case}")),
                    Err(error) => {
                        assert!(
                            matches!(
                                error,
                                CoordinatorClientError::Protocol {
                                    status: 200,
                                    failure:
                                        registry_coordinator_client::CoordinatorProtocolFailure::Body,
                                }
                            ),
                            "{operation} {case}: {error:?}"
                        );
                        assert!(error.is_outcome_unknown());
                    }
                }
            }
        }
        assert_eq!(server.count(), before + 2, "each operation sends once");
    }
    assert!(
        accepted.is_empty(),
        "uncorrelated evidence accepted by {accepted:?}"
    );
}

#[tokio::test]
async fn an_inspection_carries_what_the_last_proposal_read_showed_and_the_request_link() {
    let server = Server::new(inspection()).await;
    let client = server.client();
    let id = Uuid::parse_str(RUN).unwrap();
    let observation = json!({"state":"submitted","turn":"official","submissionVersion":2,"observedAt":"2026-10-10T12:02:00Z","stateSince":"2026-10-10T12:01:00Z"});
    let mut refused = observation.clone();
    refused["state"] = json!("draft");
    refused["turn"] = json!("party");
    refused["handoffRefusal"] = json!("verification-failed");
    let mut unknown = observation.clone();
    unknown["applicant"] = json!("protected-canary");
    let mut outside = observation.clone();
    outside["submissionVersion"] = json!("protected-canary");
    let followed = |observation: Option<&Value>, link: Option<&str>| {
        let mut waiting = wait("notify");
        if let Some(observation) = observation {
            waiting["lastObservation"] = observation.clone();
        }
        if let Some(link) = link {
            waiting["requestLink"] = json!(link);
        }
        let mut document = inspection();
        document["steps"] = json!([
            step("send", "delivered", false),
            step("notify", "pending", false)
        ]);
        document["effects"] = json!([effect("send", "accepted")]);
        document["waits"] = json!([waiting]);
        document
    };
    let link = "https://breg.example.invalid/requests/one";
    for (case, document, valid) in [
        (
            "an answered read and the request link",
            followed(Some(&observation), Some(link)),
            true,
        ),
        (
            "a hand-off refusal without a link",
            followed(Some(&refused), None),
            true,
        ),
        (
            "a link before any answered read",
            followed(None, Some(link)),
            true,
        ),
        (
            "a submission version that is not a number",
            followed(Some(&outside), None),
            false,
        ),
    ] {
        server.answer(200, "application/json", &document.to_string());
        let answer = client.inspect(&token(), id).await;
        if valid {
            let inspection = answer.unwrap_or_else(|error| panic!("{case}: {error:?}"));
            assert_eq!(
                serde_json::to_value(&inspection.value).unwrap(),
                document,
                "{case}"
            );
            let wait = &inspection.value.waits[0];
            assert_eq!(
                wait.request_link.as_deref(),
                document["waits"][0]["requestLink"].as_str(),
                "{case}"
            );
            if let Some(observed) = &wait.last_observation {
                assert_eq!(
                    observed.turn.as_deref(),
                    document["waits"][0]["lastObservation"]["turn"].as_str()
                );
            }
        } else {
            let error = answer.err().unwrap_or_else(|| panic!("{case} accepted"));
            assert!(
                matches!(
                    error,
                    CoordinatorClientError::Protocol {
                        status: 200,
                        failure: registry_coordinator_client::CoordinatorProtocolFailure::Body,
                    }
                ),
                "{case}: {error:?}"
            );
            assert!(!format!("{error:?}").contains("protected-canary"));
        }
    }
    server.answer(
        200,
        "application/json",
        &followed(Some(&unknown), None).to_string(),
    );
    let inspection = client
        .inspect(&token(), id)
        .await
        .expect("an observation member the client does not know is ignored");
    assert_eq!(
        serde_json::to_value(&inspection.value).unwrap(),
        followed(Some(&observation), None),
        "the unknown member is dropped, not kept"
    );
}

#[tokio::test]
async fn a_cancellation_receipt_must_record_the_cancellation_or_a_settled_run() {
    let server = Server::new(status()).await;
    let client = server.client();
    let id = Uuid::parse_str(RUN).unwrap();
    // (state, outcome, restoreReviewRequired, cancelRequested, authoredCancelRequested, valid)
    let mut cases = vec![
        // An ordinary live status is not a cancellation receipt.
        ("running", None, false, false, false, false),
        ("attention", None, false, false, false, false),
        ("cancel-requested", None, false, false, false, false),
        // The runtime marks every run it stops.
        ("running", None, false, true, false, true),
        ("attention", None, false, true, false, true),
        ("cancel-requested", None, false, true, false, true),
        // An authored onCancel path keeps running its cleanup.
        ("running", None, false, false, true, true),
        // Restore review projects attention over a run that already settled.
        ("attention", Some("completed"), true, false, false, true),
        ("attention", None, true, false, false, true),
    ];
    for state in [
        "failed",
        "cancelled",
        "cancelled-after-effect",
        "expired",
        "finished",
    ] {
        let outcome = (state == "finished").then_some("completed");
        cases.push((state, outcome, false, false, false, true));
    }
    let mut accepted = Vec::new();
    for (state, outcome, restore, cancel, authored, valid) in cases {
        let mut run = status();
        run["state"] = json!(state);
        run["outcome"] = json!(outcome);
        run["restoreReviewRequired"] = json!(restore);
        run["cancelRequested"] = json!(cancel);
        run["authoredCancelRequested"] = json!(authored);
        server.answer(200, "application/json", &run.to_string());
        let before = server.count();
        let case = format!("{state} restore={restore} cancel={cancel} authored={authored}");
        match client
            .cancel(
                &token(),
                id,
                &reason(CoordinatorReasonCode::RequestWithdrawn),
            )
            .await
        {
            Ok(answer) if valid => assert_eq!(answer.value.state, state),
            Ok(_) => accepted.push(case),
            Err(error) => {
                assert!(!valid, "{case} refused: {error:?}");
                assert!(
                    matches!(
                        error,
                        CoordinatorClientError::Protocol {
                            status: 200,
                            failure: registry_coordinator_client::CoordinatorProtocolFailure::Body,
                        }
                    ),
                    "{case}: {error:?}"
                );
                assert!(error.is_outcome_unknown());
            }
        }
        assert_eq!(server.count(), before + 1, "a cancellation is sent once");
    }
    assert!(
        accepted.is_empty(),
        "live statuses accepted as cancellation receipts: {accepted:?}"
    );
}

#[tokio::test]
async fn explicit_admission_preserves_prefix_key_input_and_single_exchange() {
    let server = Server::new(status()).await;
    let client = server.client();
    let outcome = client
        .start(&token(), "event-start-original", &request())
        .await
        .unwrap();
    assert_eq!(outcome.value.run_id.to_string(), RUN);
    assert_eq!(outcome.value.state, "running");
    let seen = server.fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, Method::POST);
    assert_eq!(seen[0].1, "/deployment/v1/runs");
    assert_eq!(seen[0].2.as_deref(), Some("event-start-original"));
    assert_eq!(
        serde_json::from_slice::<Value>(&seen[0].3).unwrap(),
        serde_json::to_value(request()).unwrap()
    );
}

#[tokio::test]
async fn status_inspection_and_receipt_reconciliation_use_only_their_exact_routes() {
    let server = Server::new(status()).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    client.status(&token(), run).await.unwrap();
    server.answer(200, "application/json", &inspection().to_string());
    let inspected = client.inspect(&token(), run).await.unwrap();
    assert!(inspected.value.steps[0].uncertain);
    let recovered = client
        .reconcile(
            &token(),
            run,
            &referenced_reason(CoordinatorReasonCode::ResponseLost, "INC-4821"),
        )
        .await
        .unwrap();
    assert!(recovered.value.recovery.operation.unwrap().read_receipt);
    let seen = server.fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].0, Method::GET);
    assert_eq!(seen[1].1, format!("/deployment/v1/runs/{RUN}/inspect"));
    assert_eq!(seen[2].1, format!("/deployment/v1/runs/{RUN}/reconcile"));
    assert_eq!(
        serde_json::from_slice::<Value>(&seen[2].3).unwrap(),
        json!({"reasonCode":"response-lost","operatorReference":"INC-4821"})
    );
    assert!(seen.iter().all(|s| s.2.is_none()));
}

#[tokio::test]
async fn a_receipt_check_answer_is_typed_and_absent_from_an_older_coordinator() {
    use registry_coordinator_client::{ReceiptCheck, ReceiptCheckResult};
    let server = Server::new(status()).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    let why = referenced_reason(CoordinatorReasonCode::ResponseLost, "INC-4821");
    for (check, expected) in [
        (None, None),
        (
            Some(json!({"result":"confirmed","lasting":false})),
            Some((ReceiptCheckResult::Confirmed, false)),
        ),
        (
            Some(json!({"result":"not-confirmed","lasting":false})),
            Some((ReceiptCheckResult::NotConfirmed, false)),
        ),
        (
            Some(json!({"result":"still-unknown","lasting":false})),
            Some((ReceiptCheckResult::StillUnknown, false)),
        ),
        (
            Some(json!({"result":"unavailable","lasting":true})),
            Some((ReceiptCheckResult::Unavailable, true)),
        ),
    ] {
        let mut document = inspection();
        if let Some(check) = check {
            document["receiptCheck"] = check;
        }
        server.answer(200, "application/json", &document.to_string());
        let answer = client.reconcile(&token(), run, &why).await.unwrap().value;
        assert_eq!(
            answer.receipt_check,
            expected.map(|(result, lasting)| ReceiptCheck { result, lasting })
        );
        assert_eq!(serde_json::to_value(answer).unwrap(), document);
    }
}

#[test]
fn an_inspection_carries_the_connection_and_the_names_when_the_server_sends_them() {
    let older: registry_coordinator_client::RunInspection =
        serde_json::from_value(inspection()).unwrap();
    assert_eq!(older.steps[0].connection, None);
    assert_eq!(older.recovery.connection, None);
    let mut document = inspection();
    document["steps"][0]["connection"] = json!("notices");
    document["recovery"]["connection"] = json!("notices");
    document["run"]["workflowLabel"] = json!("Nursing notice");
    document["run"]["office"] = json!("wards");
    document["run"]["officeLabel"] = json!("Ward office");
    document["run"]["followUpRecordedAt"] = json!("2026-10-10T12:04:00Z");
    let read: registry_coordinator_client::RunInspection =
        serde_json::from_value(document.clone()).unwrap();
    assert_eq!(read.steps[0].connection.as_deref(), Some("notices"));
    assert_eq!(read.recovery.connection.as_deref(), Some("notices"));
    assert_eq!(read.run.workflow_label.as_deref(), Some("Nursing notice"));
    assert_eq!(read.run.office_label.as_deref(), Some("Ward office"));
    assert_eq!(serde_json::to_value(read).unwrap(), document);
}

fn resolved_handover() -> Value {
    let mut data = inspection_with_work();
    data["run"]["state"] = json!("finished");
    data["run"]["outcome"] = json!("expired");
    data["followUp"]["resolvedAt"] = json!("2026-10-10T12:03:00Z");
    data["followUp"]["resolvedBy"] = json!("person");
    data["followUp"]["noticeRequired"] = json!(false);
    data["followUp"]["requestMayBeOpen"] = json!(false);
    data["reminders"][0]["state"] = json!("accepted");
    data
}

#[tokio::test]
async fn office_actions_send_only_the_selected_evidence_and_return_the_correlated_run() {
    let mut receipt = inspection_with_work();
    receipt["reminders"][1]["visit"] = json!(256);
    let server = Server::new(receipt).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    let reference = OperatorReference::parse("OFFICE-1").unwrap();
    let notice = OperatorReference::parse("NOTICE-2").unwrap();
    let checked = client
        .reconcile_reminder(
            &token(),
            run,
            "notify",
            256,
            &referenced_reason(CoordinatorReasonCode::ResponseLost, "INC-1"),
        )
        .await
        .unwrap();
    assert_eq!(checked.value.reminders[1].visit, 256);

    let mut closed = inspection_with_work();
    closed["reminders"][1]["visit"] = json!(256);
    closed["reminders"][1]["state"] = json!("unknown");
    server.answer(200, "application/json", &closed.to_string());
    let open = client
        .settle_reminder(&token(), run, "notify", 256, &reference)
        .await;
    assert!(open.is_err(), "nobody closed this message");
    closed["reminders"][1]["resolvedAt"] = json!("2026-10-10T12:04:00Z");
    closed["reminders"][1]["resolvedBy"] = json!("person");
    server.answer(200, "application/json", &closed.to_string());
    let closed = client
        .settle_reminder(&token(), run, "notify", 256, &reference)
        .await
        .unwrap();
    let closed = &closed.value.reminders[1];
    assert_eq!(closed.state, ReminderState::Unknown);
    assert_eq!(closed.resolved_by, Some(ResolvedBy::Person));

    let mut administrative = resolved_handover();
    administrative["followUp"]["resolution"] = json!("recorded-reference");
    administrative["followUp"]
        .as_object_mut()
        .unwrap()
        .remove("continuation");
    server.answer(200, "application/json", &administrative.to_string());
    let settled = client
        .resolve_follow_up(&token(), run, &reference)
        .await
        .unwrap();
    assert!(settled.value.follow_up.unwrap().resolved_at.is_some());

    let late = resolved_handover();
    let mut child = status();
    child["runId"] = late["followUp"]["continuation"].clone();
    server.answer(200, "application/json", &child.to_string());
    let accepted = client
        .accept_late_decision(&token(), run, &reference)
        .await
        .unwrap();
    assert_eq!(json!(accepted.value.run_id), child["runId"]);
    server.answer(200, "application/json", &late.to_string());
    let resolved = client
        .resolve_late_decision(&token(), run, &reference, &notice)
        .await
        .unwrap();
    assert_eq!(resolved.value.run.run_id, run);
    let confirmed = client
        .confirm_follow_up(&token(), run, CoordinatorReasonCode::SettledOutOfBand)
        .await
        .unwrap();
    assert_eq!(confirmed.value.run.run_id, run);

    let seen = server.fixture.seen.lock().unwrap();
    let expected = [
        (
            "reconcile-reminder",
            json!({"step":"notify","visit":256,"reasonCode":"response-lost","operatorReference":"INC-1"}),
        ),
        (
            "settle-reminder",
            json!({"step":"notify","visit":256,"reasonCode":"settled-out-of-band","operatorReference":"OFFICE-1"}),
        ),
        (
            "settle-reminder",
            json!({"step":"notify","visit":256,"reasonCode":"settled-out-of-band","operatorReference":"OFFICE-1"}),
        ),
        (
            "resolve-follow-up",
            json!({"reasonCode":"settled-out-of-band","operatorReference":"OFFICE-1"}),
        ),
        (
            "accept-late-decision",
            json!({"reasonCode":"other","operatorReference":"OFFICE-1"}),
        ),
        (
            "resolve-late-decision",
            json!({"outcomeReference":"OFFICE-1","noticeReference":"NOTICE-2"}),
        ),
        (
            "confirm-follow-up",
            json!({"reasonCode":"settled-out-of-band"}),
        ),
    ];
    assert_eq!(seen.len(), expected.len());
    for ((method, path, key, body), (action, expected_body)) in seen.iter().zip(expected) {
        assert_eq!(method, Method::POST);
        assert_eq!(path, &format!("/deployment/v1/runs/{RUN}/{action}"));
        assert!(key.is_none());
        assert_eq!(
            serde_json::from_slice::<Value>(body).unwrap(),
            expected_body
        );
    }
}

#[tokio::test]
async fn office_actions_reject_bad_selectors_and_missing_or_repeated_evidence_before_io() {
    let server = Server::new(inspection()).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    for (step, visit, code) in [
        ("", 1, CoordinatorReasonCode::ResponseLost),
        ("not/a/name", 1, CoordinatorReasonCode::ResponseLost),
        (&"a".repeat(65), 1, CoordinatorReasonCode::ResponseLost),
        ("notify", 0, CoordinatorReasonCode::ResponseLost),
        ("notify", 257, CoordinatorReasonCode::ResponseLost),
        ("notify", 1, CoordinatorReasonCode::Other),
    ] {
        assert!(matches!(
            client
                .reconcile_reminder(&token(), run, step, visit, &reason(code))
                .await,
            Err(CoordinatorClientError::InvalidRequest { .. })
        ));
    }
    let reference = OperatorReference::parse("OFFICE-1").unwrap();
    assert!(matches!(
        client
            .resolve_late_decision(&token(), run, &reference, &reference)
            .await,
        Err(CoordinatorClientError::InvalidRequest { .. })
    ));
    let notice = OperatorReference::parse("NOTICE-2").unwrap();
    for error in [
        client
            .reconcile_reminder(
                &token(),
                Uuid::nil(),
                "notify",
                1,
                &reason(CoordinatorReasonCode::ResponseLost),
            )
            .await
            .err()
            .unwrap(),
        client
            .resolve_follow_up(&token(), Uuid::nil(), &reference)
            .await
            .err()
            .unwrap(),
        client
            .accept_late_decision(&token(), Uuid::nil(), &reference)
            .await
            .err()
            .unwrap(),
        client
            .confirm_follow_up(
                &token(),
                Uuid::nil(),
                CoordinatorReasonCode::SettledOutOfBand,
            )
            .await
            .err()
            .unwrap(),
        client
            .confirm_follow_up(&token(), run, CoordinatorReasonCode::Other)
            .await
            .err()
            .unwrap(),
        client
            .resolve_late_decision(&token(), Uuid::nil(), &reference, &notice)
            .await
            .err()
            .unwrap(),
    ] {
        assert!(matches!(
            error,
            CoordinatorClientError::InvalidRequest { .. }
        ));
    }
    assert_eq!(server.count(), 0);
}

#[tokio::test]
async fn office_actions_require_evidence_for_the_requested_run_and_visit() {
    let server = Server::new(inspection()).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    let reference = OperatorReference::parse("OFFICE-1").unwrap();
    let notice = OperatorReference::parse("NOTICE-2").unwrap();
    let mut wrong_run = resolved_handover();
    wrong_run["run"]["runId"] = wrong_run["followUp"]["continuation"].clone();
    let mut rejected = inspection_with_work();
    rejected["reminders"][0]["state"] = json!("rejected");
    let mut wrong_step = resolved_handover();
    wrong_step["reminders"][0]["step"] = json!("other");
    for body in [
        inspection(),
        inspection_with_work(),
        rejected,
        wrong_step,
        wrong_run.clone(),
    ] {
        server.answer(200, "application/json", &body.to_string());
        assert!(matches!(
            client
                .reconcile_reminder(
                    &token(),
                    run,
                    "notify",
                    1,
                    &reason(CoordinatorReasonCode::ResponseLost)
                )
                .await,
            Err(CoordinatorClientError::Protocol { status: 200, .. })
        ));
    }
    let mut late = resolved_handover();
    late["followUp"]
        .as_object_mut()
        .unwrap()
        .remove("continuation");
    server.answer(200, "application/json", &late.to_string());
    // A late decision can be recorded without an eligible linked run.
    client
        .resolve_late_decision(&token(), run, &reference, &notice)
        .await
        .unwrap();
    assert!(matches!(
        client.resolve_follow_up(&token(), run, &reference).await,
        Err(CoordinatorClientError::Protocol { status: 200, .. })
    ));
    late["followUp"]["resolution"] = json!("recorded-reference");
    server.answer(200, "application/json", &late.to_string());
    assert!(matches!(
        client
            .resolve_late_decision(&token(), run, &reference, &notice)
            .await,
        Err(CoordinatorClientError::Protocol { status: 200, .. })
    ));
    let mut notice_due = resolved_handover();
    notice_due["followUp"]["noticeRequired"] = json!(true);
    for body in [inspection(), inspection_with_work(), notice_due, wrong_run] {
        server.answer(200, "application/json", &body.to_string());
        for answer in [
            client.resolve_follow_up(&token(), run, &reference).await,
            client
                .resolve_late_decision(&token(), run, &reference, &notice)
                .await,
        ] {
            assert!(matches!(
                answer,
                Err(CoordinatorClientError::Protocol { status: 200, .. })
            ));
        }
    }
    server.answer(200, "application/json", &status().to_string());
    assert!(matches!(
        client.accept_late_decision(&token(), run, &reference).await,
        Err(CoordinatorClientError::Protocol { status: 200, .. })
    ));
}

#[tokio::test]
async fn office_actions_never_resend_an_uncertain_mutation() {
    let server = Server::new(inspection()).await;
    let client = server.client_with_retries(2);
    let run = Uuid::parse_str(RUN).unwrap();
    let reference = OperatorReference::parse("OFFICE-1").unwrap();
    let notice = OperatorReference::parse("NOTICE-2").unwrap();
    server.answer(503, PROBLEM_MEDIA, &problem(503, "service.unavailable"));
    for error in [
        client
            .reconcile_reminder(
                &token(),
                run,
                "notify",
                1,
                &reason(CoordinatorReasonCode::ResponseLost),
            )
            .await
            .err()
            .unwrap(),
        client
            .resolve_follow_up(&token(), run, &reference)
            .await
            .err()
            .unwrap(),
        client
            .accept_late_decision(&token(), run, &reference)
            .await
            .err()
            .unwrap(),
        client
            .resolve_late_decision(&token(), run, &reference, &notice)
            .await
            .err()
            .unwrap(),
    ] {
        assert!(error.is_outcome_unknown());
    }
    assert_eq!(server.count(), 4);
}

fn retry_scheduled() -> Value {
    json!({"runId":RUN,"status":"retry-scheduled"})
}

#[tokio::test]
async fn listing_retry_and_cancellation_use_only_their_exact_routes() {
    let server = Server::new(json!({"runs":[status()]})).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    let listed = client.list(&token(), 5).await.unwrap();
    assert_eq!(listed.value.runs.len(), 1);
    assert_eq!(listed.value.runs[0].run_id, run);
    server.answer(200, "application/json", &retry_scheduled().to_string());
    let scheduled = client
        .retry_same(
            &token(),
            run,
            &referenced_reason(CoordinatorReasonCode::ReceiverRecovered, "CHG-4821"),
        )
        .await
        .unwrap();
    assert_eq!(scheduled.value.run_id, run);
    assert_eq!(scheduled.value.status, "retry-scheduled");
    let mut cancelled = status();
    cancelled["cancelRequested"] = json!(true);
    server.answer(200, "application/json", &cancelled.to_string());
    let cancelled = client
        .cancel(
            &token(),
            run,
            &reason(CoordinatorReasonCode::RequestWithdrawn),
        )
        .await
        .unwrap();
    assert!(cancelled.value.cancel_requested);
    let seen = server.fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].0, Method::GET);
    assert_eq!(seen[0].1, "/deployment/v1/runs?limit=5");
    assert!(seen[0].3.is_empty());
    assert_eq!(seen[1].0, Method::POST);
    assert_eq!(seen[1].1, format!("/deployment/v1/runs/{RUN}/retry-same"));
    assert_eq!(
        serde_json::from_slice::<Value>(&seen[1].3).unwrap(),
        json!({"reasonCode":"receiver-recovered","operatorReference":"CHG-4821"})
    );
    assert_eq!(seen[2].0, Method::POST);
    assert_eq!(seen[2].1, format!("/deployment/v1/runs/{RUN}/cancel"));
    assert_eq!(
        serde_json::from_slice::<Value>(&seen[2].3).unwrap(),
        json!({"reasonCode":"request-withdrawn"})
    );
    assert!(
        seen.iter().all(|s| s.2.is_none()),
        "no key is ever invented"
    );
}

#[tokio::test]
async fn conditional_retry_sends_the_expected_step_and_generation_once() {
    let server = Server::new(retry_scheduled()).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    let expected = ExpectedRetry {
        step: "notify".into(),
        generation: 7,
        code: Some("caller-changed".into()),
    };

    let scheduled = client
        .retry_same_if(
            &token(),
            run,
            &referenced_reason(CoordinatorReasonCode::ReceiverRecovered, "CHG-4821"),
            &expected,
        )
        .await
        .unwrap();

    assert_eq!(scheduled.value.run_id, run);
    let seen = server.fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, Method::POST);
    assert_eq!(seen[0].1, format!("/deployment/v1/runs/{RUN}/retry-same"));
    assert_eq!(
        serde_json::from_slice::<Value>(&seen[0].3).unwrap(),
        json!({
            "reasonCode":"receiver-recovered",
            "operatorReference":"CHG-4821",
            "expected":{"step":"notify","generation":7,"code":"caller-changed"}
        })
    );
    assert!(seen[0].2.is_none());
}

#[tokio::test]
async fn conditional_cancel_sends_the_inspected_state_once() {
    let mut cancelled = status();
    cancelled["cancelRequested"] = json!(true);
    let server = Server::new(cancelled).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    let why = reason(CoordinatorReasonCode::RequestWithdrawn);
    let expected = ExpectedCancel {
        step: "notify".into(),
        generation: 7,
        held: true,
        checked: None,
        attempt: None,
    };
    let answer = client
        .cancel_if(&token(), run, &why, &expected)
        .await
        .unwrap();
    assert!(answer.value.cancel_requested);
    for (step, generation) in [("", 1), ("has space", 1), ("notify", 0)] {
        let invalid = ExpectedCancel {
            step: step.into(),
            generation,
            held: false,
            checked: None,
            attempt: None,
        };
        assert!(matches!(
            client.cancel_if(&token(), run, &why, &invalid).await,
            Err(CoordinatorClientError::InvalidRequest { .. })
        ));
    }
    let seen = server.fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, Method::POST);
    assert_eq!(seen[0].1, format!("/deployment/v1/runs/{RUN}/cancel"));
    assert_eq!(
        serde_json::from_slice::<Value>(&seen[0].3).unwrap(),
        json!({
            "reasonCode":"request-withdrawn",
            "expected":{"step":"notify","generation":7,"held":true}
        })
    );
    assert!(seen[0].2.is_none());
}

#[tokio::test]
async fn a_cancel_after_a_look_at_the_receiver_needs_a_reference() {
    let mut cancelled = status();
    cancelled["state"] = json!("cancelled-after-effect");
    let server = Server::new(cancelled).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    let expected = ExpectedCancel {
        step: "notify".into(),
        generation: 7,
        held: false,
        checked: Some(Checked::PaymentProvider),
        attempt: Some(3),
    };
    let mut why = CoordinatorReason {
        reason_code: CoordinatorReasonCode::SettledOutOfBand,
        operator_reference: None,
    };
    assert!(matches!(
        client.cancel_if(&token(), run, &why, &expected).await,
        Err(CoordinatorClientError::InvalidRequest { .. })
    ));
    why.operator_reference = Some(OperatorReference::parse("TKT-1482").unwrap());
    for (checked, attempt) in [
        (expected.checked, None),
        (None, expected.attempt),
        (expected.checked, Some(-1)),
    ] {
        let half = ExpectedCancel {
            checked,
            attempt,
            ..expected.clone()
        };
        assert!(matches!(
            client.cancel_if(&token(), run, &why, &half).await,
            Err(CoordinatorClientError::InvalidRequest { .. })
        ));
    }
    client
        .cancel_if(&token(), run, &why, &expected)
        .await
        .unwrap();
    let seen = server.fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&seen[0].3).unwrap(),
        json!({
            "reasonCode":"settled-out-of-band", "operatorReference":"TKT-1482",
            "expected":{"step":"notify","generation":7,"held":false,"checked":"payment-provider","attempt":3}
        })
    );
}

#[tokio::test]
async fn invalid_conditional_retry_expectations_are_refused_before_io() {
    let server = Server::new(retry_scheduled()).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    for expected in [
        ExpectedRetry {
            step: String::new(),
            generation: 1,
            code: None,
        },
        ExpectedRetry {
            step: "has space".into(),
            generation: 1,
            code: None,
        },
        ExpectedRetry {
            step: "s".repeat(65),
            generation: 1,
            code: None,
        },
        ExpectedRetry {
            step: "notify".into(),
            generation: 0,
            code: None,
        },
        ExpectedRetry {
            step: "notify".into(),
            generation: -1,
            code: None,
        },
        ExpectedRetry {
            step: "notify".into(),
            generation: 1,
            code: Some("has space".into()),
        },
    ] {
        assert!(matches!(
            client
                .retry_same_if(
                    &token(),
                    run,
                    &reason(CoordinatorReasonCode::ResponseLost),
                    &expected,
                )
                .await,
            Err(CoordinatorClientError::InvalidRequest { .. })
        ));
    }
    assert_eq!(server.count(), 0);
}

#[tokio::test]
async fn a_list_page_carries_the_cursor_and_filters_without_interpreting_the_cursor() {
    let mut matching = status();
    matching["state"] = json!("attention");
    let server = Server::new(json!({"runs":[matching],"nextCursor":"cursor-next"})).await;
    let client = server.client();
    let query = RunListQuery::new(1)
        .with_cursor("cursor-before")
        .with_state(RunListState::Attention)
        .with_attention(true)
        .with_proposal(Uuid::parse_str("0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d").unwrap())
        .with_turn(ProposalTurn::Official);

    let page = client.list_page(&token(), &query).await.unwrap().value;

    assert_eq!(page.next_cursor.as_deref(), Some("cursor-next"));
    let seen = server.fixture.seen.lock().unwrap();
    assert_eq!(
        seen[0].1,
        "/deployment/v1/runs?limit=1&cursor=cursor-before&state=attention&attention=true&proposal=0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d&turn=official"
    );
}

#[tokio::test]
async fn an_operator_can_page_through_unconfirmed_reminders_with_or_without_an_office() {
    let mut closed = status();
    closed["state"] = json!("finished");
    closed["outcome"] = json!("applied");
    let server = Server::new(json!({"runs":[closed],"nextCursor":"second"})).await;
    let client = server.client();
    let first = RunListQuery::new(1).with_unknown_reminders();
    let page = client.list_page(&token(), &first).await.unwrap().value;
    assert_eq!(page.runs[0].state, "finished");
    let next = first.clone().with_cursor(page.next_cursor.unwrap());
    server.answer(200, "application/json", r#"{"runs":[]}"#);
    client.list_page(&token(), &next).await.unwrap();
    client
        .list_page(&token(), &first.with_office("permits"))
        .await
        .unwrap();
    client
        .list_page(&token(), &RunListQuery::new(1))
        .await
        .unwrap();
    let seen = server.fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    assert_eq!(seen[0].1, "/deployment/v1/runs?limit=1&reminder=unknown");
    assert_eq!(
        seen[1].1,
        "/deployment/v1/runs?limit=1&cursor=second&reminder=unknown"
    );
    assert_eq!(
        seen[2].1,
        "/deployment/v1/runs?limit=1&office=permits&reminder=unknown"
    );
    assert_eq!(seen[3].1, "/deployment/v1/runs?limit=1");
}

#[tokio::test]
async fn an_operator_can_find_messages_that_were_not_sent() {
    let server = Server::new(json!({"runs":[]})).await;
    let client = server.client();
    let rejected = RunListQuery::new(1).with_rejected_reminders();
    client.list_page(&token(), &rejected).await.unwrap();
    let retry = RunListQuery::new(1).with_retry_reminders();
    client.list_page(&token(), &retry).await.unwrap();
    // One query selects one state of a message.
    for both in [
        rejected.with_unknown_reminders(),
        retry.clone().with_unknown_reminders(),
        retry.with_rejected_reminders(),
    ] {
        assert!(client.list_page(&token(), &both).await.is_err());
    }
    let seen = server.fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].1, "/deployment/v1/runs?limit=1&reminder=rejected");
    assert_eq!(seen[1].1, "/deployment/v1/runs?limit=1&reminder=retry");
}

#[tokio::test]
async fn a_list_page_carries_the_place_doubt_and_time_filters_and_must_satisfy_them() {
    let server = Server::new(json!({"runs":[status()]})).await;
    let client = server.client();
    let run = status();
    let deadline: DateTime<Utc> = run["deadlineAt"].as_str().unwrap().parse().unwrap();
    let after = deadline + std::time::Duration::from_secs(1);
    let query = RunListQuery::new(1)
        .with_workflow(run["workflow"].as_str().unwrap())
        .with_workflow_revision(run["workflowRevision"].as_str().unwrap())
        .with_step(run["step"].as_str().unwrap())
        .with_failure_code("none")
        .with_uncertain(run["uncertain"].as_bool().unwrap())
        .with_current()
        .with_waiting()
        .with_open_work()
        .with_deadline_before(after)
        .with_wait_ends_before(after)
        .with_ran_out(RanOut::Wait, deadline, after)
        .with_ran_out_step("await-payment")
        .with_order(RunListOrder::Deadline);

    assert!(client.list_page(&token(), &query).await.is_ok());
    let sent: Vec<(String, String)> = {
        let seen = server.fixture.seen.lock().unwrap();
        let sent = seen[0].1.split_once('?').unwrap().1;
        Url::parse(&format!("http://localhost/?{sent}"))
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect()
    };
    let text = |time: DateTime<Utc>| time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    let (time, start) = (text(after), text(deadline));
    let expected = [
        ("limit", "1"),
        ("workflow", run["workflow"].as_str().unwrap()),
        (
            "workflowRevision",
            run["workflowRevision"].as_str().unwrap(),
        ),
        ("step", run["step"].as_str().unwrap()),
        ("failureCode", "none"),
        ("ranOutStep", "await-payment"),
        ("ranOut", "wait"),
        (
            "uncertain",
            if run["uncertain"] == true {
                "true"
            } else {
                "false"
            },
        ),
        ("current", "true"),
        ("waiting", "true"),
        ("openWork", "true"),
        ("deadlineBefore", time.as_str()),
        ("waitEndsBefore", time.as_str()),
        ("ranOutAfter", start.as_str()),
        ("ranOutBefore", time.as_str()),
        ("order", "deadline"),
    ]
    .map(|(name, value)| (name.to_owned(), value.to_owned()));
    assert_eq!(sent, expected);

    for (query, case) in [
        (RunListQuery::new(1).with_workflow("another"), "workflow"),
        (
            RunListQuery::new(1)
                .with_workflow(run["workflow"].as_str().unwrap())
                .with_step("another"),
            "step",
        ),
        (
            RunListQuery::new(1).with_failure_code("another"),
            "failure code",
        ),
        (
            RunListQuery::new(1).with_uncertain(!run["uncertain"].as_bool().unwrap()),
            "uncertain",
        ),
        (
            RunListQuery::new(1).with_deadline_before(deadline),
            "time limit",
        ),
    ] {
        assert!(
            matches!(
                client.list_page(&token(), &query).await,
                Err(CoordinatorClientError::Protocol { .. })
            ),
            "a run outside the {case} filter is a protocol failure"
        );
    }

    let before = server.count();
    let days = |days: u64| deadline + std::time::Duration::from_secs(days * 24 * 60 * 60);
    let mut without_a_reason = RunListQuery::new(1).with_ran_out(RanOut::Case, deadline, after);
    without_a_reason.ran_out = None;
    let mut without_an_end = RunListQuery::new(1).with_ran_out(RanOut::Case, deadline, after);
    without_an_end.ran_out_before = None;
    for query in [
        without_a_reason,
        without_an_end,
        RunListQuery::new(1).with_ran_out(RanOut::Case, after, deadline),
        RunListQuery::new(1).with_ran_out(RanOut::Case, deadline, days(32)),
        RunListQuery::new(1)
            .with_ran_out(RanOut::Wait, deadline, after)
            .with_ran_out_step("review"),
        RunListQuery::new(1)
            .with_workflow("permit")
            .with_ran_out_step("review"),
        RunListQuery::new(1).with_step("review"),
        RunListQuery::new(1).with_workflow_revision(format!("sha256:{}", "0a".repeat(32))),
        RunListQuery::new(1)
            .with_workflow("permit")
            .with_workflow_revision("sha256:00"),
        RunListQuery::new(1).with_workflow("a.b"),
        RunListQuery::new(1).with_failure_code("has space"),
    ] {
        assert!(matches!(
            client.list_page(&token(), &query).await,
            Err(CoordinatorClientError::InvalidRequest { .. })
        ));
    }
    assert_eq!(server.count(), before);
}

fn counts() -> Value {
    json!({
        "observedAt": "2026-10-10T12:00:00Z",
        "scope": {"workflows": ["permit"]},
        "truncated": false,
        "deadlineBefore": "2026-10-11T12:00:00Z",
        "waitEndsBefore": "2026-10-12T12:00:00Z",
        "groups": [{
            "workflow": "permit",
            "workflowLabel": "Permit application",
            "workflowRevision": format!("sha256:{}", "0a".repeat(32)),
            "step": "await-review",
            "stepLabel": null,
            "state": "running",
            "failureCode": null,
            "uncertain": false,
            "connection": "casework",
            "count": 3,
            "earliestAdmittedAt": "2026-10-01T12:00:00Z",
            "latestAdmittedAt": "2026-10-09T12:00:00Z",
            "earliestStoppedAt": null,
            "latestStoppedAt": null,
            "nearestDeadlineAt": "2026-10-11T09:00:00Z",
            "deadlineSoon": 1,
            "waiting": {"count": 3, "oldestStartedAt": "2026-10-01T12:01:00Z", "endingSoon": 2}
        }],
        "officeWork": [{
            "workflow": "permit",
            "office": "permits",
            "officeLabel": "Permit office",
            "count": 2,
            "oldestRecordedAt": "2026-10-02T12:00:00Z"
        }],
        "runsWithUnconfirmedReminder": 1,
        "ranOut": {
            "from": "2026-10-03T12:00:00Z",
            "to": "2026-10-10T12:00:00Z",
            "steps": [{
                "workflow": "permit",
                "workflowLabel": "Permit application",
                "workflowRevision": format!("sha256:{}", "0a".repeat(32)),
                "step": "await-review",
                "stepLabel": null,
                "byCaseLimit": 0,
                "byWaitLimit": 4
            }]
        }
    })
}

#[tokio::test]
async fn counts_send_their_query_and_stay_within_their_scope() {
    let server = Server::new(counts()).await;
    let client = server.client();
    let read = client
        .counts(&token(), &RunCountQuery::new())
        .await
        .unwrap()
        .value;
    assert_eq!(serde_json::to_value(&read).unwrap(), counts());
    let query = RunCountQuery::new()
        .with_workflow("permit")
        .with_deadline_before(read.deadline_before)
        .with_wait_ends_before(read.wait_ends_before)
        .with_ran_out_period(read.ran_out.from, read.ran_out.to);
    assert!(client.counts(&token(), &query).await.is_ok());
    {
        let seen = server.fixture.seen.lock().unwrap();
        assert_eq!(seen[0].1, "/deployment/v1/run-counts");
        let query = Url::parse(&format!("http://localhost{}", seen[1].1)).unwrap();
        assert_eq!(
            query.query_pairs().into_owned().collect::<Vec<_>>(),
            [
                ("workflow", "permit"),
                ("deadlineBefore", "2026-10-11T12:00:00Z"),
                ("waitEndsBefore", "2026-10-12T12:00:00Z"),
                ("ranOutAfter", "2026-10-03T12:00:00Z"),
                ("ranOutBefore", "2026-10-10T12:00:00Z"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
        );
    }

    let sent = server.count();
    for query in [
        RunCountQuery::new().with_workflow("a.b"),
        RunCountQuery::new().with_ran_out_period(read.ran_out.to, read.ran_out.from),
    ] {
        assert!(matches!(
            client.counts(&token(), &query).await,
            Err(CoordinatorClientError::InvalidRequest { .. })
        ));
    }
    assert_eq!(server.count(), sent);

    assert!(matches!(
        client
            .counts(&token(), &RunCountQuery::new().with_workflow("another"))
            .await,
        Err(CoordinatorClientError::Protocol { .. })
    ));
    for list in ["/groups/0", "/officeWork/0", "/ranOut/steps/0"] {
        let mut outside = counts();
        outside.pointer_mut(list).unwrap()["workflow"] = json!("another");
        server.answer(200, "application/json", &outside.to_string());
        assert!(
            matches!(
                client.counts(&token(), &RunCountQuery::new()).await,
                Err(CoordinatorClientError::Protocol { .. })
            ),
            "{list} outside the scope is a protocol failure"
        );
    }
}

fn history() -> Value {
    json!({
        "runId": RUN,
        "workflow": "permit",
        "workflowRevision": format!("sha256:{}", "0a".repeat(32)),
        "complete": true,
        "items": [{
            "recordedAt": "2026-10-10T12:00:00Z",
            "kind": "a-later-kind",
            "step": "await-review",
            "stepLabel": null,
            "visit": 2,
            "attempts": 3,
            "result": "correct",
            "resultLabel": "Correct the application",
            "cause": null,
            "reasonCode": "dependency-recovered",
            "operatorReference": "INC-1"
        }],
        "nextCursor": "next"
    })
}

#[tokio::test]
async fn a_history_page_belongs_to_its_run_and_its_limit() {
    let server = Server::new(history()).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    let read = client
        .history(&token(), run, 1, Some("opaque"))
        .await
        .unwrap()
        .value;
    assert_eq!(serde_json::to_value(&read).unwrap(), history());
    assert_eq!(
        server.fixture.seen.lock().unwrap()[0].1,
        format!("/deployment/v1/runs/{RUN}/history?limit=1&cursor=opaque")
    );

    let sent = server.count();
    for (limit, cursor) in [(0, None), (101, None), (1, Some("")), (1, Some("a\nb"))] {
        assert!(matches!(
            client.history(&token(), run, limit, cursor).await,
            Err(CoordinatorClientError::InvalidRequest { .. })
        ));
    }
    assert_eq!(server.count(), sent);

    // A service that gives no label of the next step leaves the member out.
    let mut unlabelled = history();
    let entry = unlabelled["items"][0].as_object_mut().unwrap();
    entry.remove("resultLabel").unwrap();
    server.answer(200, "application/json", &unlabelled.to_string());
    let read = client.history(&token(), run, 1, None).await.unwrap().value;
    assert_eq!(serde_json::to_value(&read).unwrap(), unlabelled);

    // Another run, a page that is too long, a short page that goes on, and a
    // cursor that leads back to the same page.
    let mut another = history();
    another["runId"] = json!(Uuid::nil());
    let mut long = history();
    long["items"] = json!([history()["items"][0], history()["items"][0]]);
    for (answer, limit, cursor) in [
        (another, 1, None),
        (long, 1, None),
        (history(), 2, None),
        (history(), 1, Some("next")),
    ] {
        server.answer(200, "application/json", &answer.to_string());
        assert!(matches!(
            client.history(&token(), run, limit, cursor).await,
            Err(CoordinatorClientError::Protocol { .. })
        ));
    }
}

#[tokio::test]
async fn pages_by_time_limit_must_strictly_ascend_by_limit_then_run_identity() {
    let server = Server::new(json!({"runs":[]})).await;
    let client = server.client();
    let limit: DateTime<Utc> = status()["deadlineAt"].as_str().unwrap().parse().unwrap();
    let run = |seconds: u64, id: &str| {
        let mut run = status();
        run["deadlineAt"] = json!(limit + std::time::Duration::from_secs(seconds));
        run["runId"] = json!(id);
        run
    };
    let low = "00000000-0000-4000-8000-000000000001";
    let high = "00000000-0000-4000-8000-000000000002";
    for (case, runs, accepted) in [
        ("nearest first", [run(0, high), run(1, low)], true),
        (
            "equal limits, lower run first",
            [run(0, low), run(0, high)],
            true,
        ),
        ("furthest first", [run(1, low), run(0, high)], false),
        (
            "equal limits, higher run first",
            [run(0, high), run(0, low)],
            false,
        ),
        ("duplicated run", [run(0, low), run(0, low)], false),
    ] {
        server.answer(200, "application/json", &json!({"runs":runs}).to_string());
        let query = RunListQuery::new(2).with_order(RunListOrder::Deadline);
        assert_eq!(
            client.list_page(&token(), &query).await.is_ok(),
            accepted,
            "{case}"
        );
    }
}

#[tokio::test]
async fn office_filters_only_request_visible_open_handovers() {
    let server = Server::new(json!({"runs":[]})).await;
    let client = server.client();
    let query = RunListQuery::new(1).with_office("permit-office");
    client.list_page(&token(), &query).await.unwrap();
    assert_eq!(
        server.fixture.seen.lock().unwrap()[0].1,
        "/deployment/v1/runs?limit=1&office=permit-office"
    );
    for office in ["", "all&limit=3", "a.b", &"a".repeat(65)] {
        let query = RunListQuery::new(1).with_office(office);
        assert!(matches!(
            client.list_page(&token(), &query).await,
            Err(CoordinatorClientError::InvalidRequest { .. })
        ));
    }
    assert_eq!(server.count(), 1);
}

#[tokio::test]
async fn a_search_for_a_case_stays_out_of_the_address_and_must_be_answered() {
    let referring = |reference: Value| {
        let mut run = status();
        run["caseReference"] = reference;
        run
    };
    let labelled = |value: Value| referring(json!({"label":"Application number","value":value}));
    let found = labelled(json!("AP/2026-17#a"));
    let server = Server::new(json!({"runs":[found.clone()]})).await;
    let client = server.client();
    let query = RunListQuery::new(1).with_case_reference("AP/2026-17#a");
    assert!(!format!("{query:?}").contains("2026"), "{query:?}");

    let page = client.list_page(&token(), &query).await.unwrap().value;
    assert_eq!(serde_json::to_value(&page.runs[0]).unwrap(), found);
    assert_eq!(
        server.fixture.seen.lock().unwrap()[0].1,
        "/deployment/v1/runs?limit=1"
    );

    // Without the header the list is not filtered. It is never shown as found.
    for run in [
        status(),
        labelled(Value::Null),
        labelled(json!("AP/2026-17")),
    ] {
        server.answer(200, "application/json", &json!({"runs":[run]}).to_string());
        let refused = client.list_page(&token(), &query).await.err().unwrap();
        assert!(matches!(
            refused,
            CoordinatorClientError::Protocol {
                failure:
                    registry_coordinator_client::CoordinatorProtocolFailure::CaseReferenceUnanswered,
                ..
            }
        ));
        let says = refused.to_string();
        assert!(says.contains("does not show the reference"), "{says}");
        assert!(!says.contains("AP/2026"), "{says}");
        assert!(client
            .list_page(&token(), &RunListQuery::new(1))
            .await
            .is_ok());
    }
    let searched = server.fixture.searched.lock().unwrap().clone();
    assert_eq!(searched, ["AP/2026-17#a"; 4], "only a search sends it");

    let before = server.count();
    for value in ["", "AP 17", "AP-17\n", "é", "a,b", &"9".repeat(65)] {
        let query = RunListQuery::new(1).with_case_reference(value);
        let refused = client.list_page(&token(), &query).await.err().unwrap();
        assert!(matches!(
            refused,
            CoordinatorClientError::InvalidRequest { .. }
        ));
    }
    assert_eq!(server.count(), before);
}

#[tokio::test]
async fn a_list_page_by_outcome_carries_it_and_must_hold_only_runs_that_finished_with_it() {
    let mut applied = status();
    applied["state"] = json!("finished");
    applied["outcome"] = json!("applied");
    let server = Server::new(json!({"runs":[applied]})).await;
    let client = server.client();
    let query = RunListQuery::new(1).with_outcome("applied");

    assert!(client.list_page(&token(), &query).await.is_ok());
    assert_eq!(
        server.fixture.seen.lock().unwrap()[0].1,
        "/deployment/v1/runs?limit=1&outcome=applied"
    );

    let mut rejected = status();
    rejected["state"] = json!("finished");
    rejected["outcome"] = json!("rejected");
    for run in [rejected, status()] {
        server.answer(200, "application/json", &json!({"runs":[run]}).to_string());
        assert!(
            matches!(
                client.list_page(&token(), &query).await,
                Err(CoordinatorClientError::Protocol { .. })
            ),
            "a run that did not finish with the outcome is a protocol failure"
        );
    }

    let before = server.count();
    for outcome in ["", "a.b", "has space", &"a".repeat(65)] {
        let query = RunListQuery::new(1).with_outcome(outcome);
        assert!(
            matches!(
                client.list_page(&token(), &query).await,
                Err(CoordinatorClientError::InvalidRequest { .. })
            ),
            "{outcome:?}"
        );
    }
    assert_eq!(server.count(), before, "an invalid outcome is never sent");
}

#[tokio::test]
async fn list_responses_must_satisfy_the_requested_effective_state_and_attention() {
    let server = Server::new(json!({"runs":[]})).await;
    let client = server.client();
    let states = [
        RunListState::Running,
        RunListState::Finished,
        RunListState::Failed,
        RunListState::Cancelled,
        RunListState::CancelledAfterEffect,
        RunListState::Expired,
        RunListState::Attention,
        RunListState::CancelRequested,
    ];
    for state in states {
        let name = serde_json::to_value(state).unwrap();
        for selected in std::iter::once(None).chain(states.into_iter().map(Some)) {
            for attention in [None, Some(false), Some(true)] {
                let mut query = RunListQuery::new(1);
                query.state = selected;
                query.attention = attention;
                let mut run = status();
                run["state"] = name.clone();
                if state == RunListState::Finished {
                    run["outcome"] = json!("completed");
                }
                server.answer(200, "application/json", &json!({"runs":[run]}).to_string());
                let before = server.count();
                let result = client.list_page(&token(), &query).await;
                let matches = selected.is_none_or(|selected| selected == state)
                    && attention.is_none_or(|selected| {
                        selected == matches!(state, RunListState::Attention | RunListState::Failed)
                    });
                if matches {
                    assert!(result.is_ok(), "{state:?}, {selected:?}, {attention:?}");
                } else {
                    assert!(
                        matches!(result, Err(CoordinatorClientError::Protocol { .. })),
                        "{state:?}, {selected:?}, {attention:?}"
                    );
                }
                assert_eq!(server.count(), before + 1, "one caller-controlled read");
            }
        }
    }
    let query = RunListQuery::new(20)
        .with_state(RunListState::Running)
        .with_attention(true);
    server.answer(200, "application/json", "{\"runs\":[]}");
    assert!(
        client.list_page(&token(), &query).await.is_ok(),
        "an empty intersection has a valid empty page"
    );
}

#[tokio::test]
async fn list_pages_must_strictly_descend_by_admission_then_run_identity() {
    let server = Server::new(json!({"runs":[]})).await;
    let client = server.client();
    let run = |admitted: &str, id: &str| {
        let mut run = status();
        run["admittedAt"] = json!(admitted);
        run["runId"] = json!(id);
        run
    };
    let low = "00000000-0000-4000-8000-000000000001";
    let high = "00000000-0000-4000-8000-000000000002";
    let early = "2026-10-10T12:00:00.000001Z";
    let late = "2026-10-10T12:00:00.000002Z";
    let cases = [
        (
            "newer admission first",
            vec![run(late, low), run(early, high)],
            true,
        ),
        (
            "equal admission, higher run first",
            vec![run(early, high), run(early, low)],
            true,
        ),
        (
            "duplicated run",
            vec![run(early, low), run(early, low)],
            false,
        ),
        (
            "older admission first",
            vec![run(early, high), run(late, low)],
            false,
        ),
        (
            "equal admission, lower run first",
            vec![run(early, low), run(early, high)],
            false,
        ),
    ];
    for (case, runs, accepted) in cases {
        server.answer(200, "application/json", &json!({"runs":runs}).to_string());
        let result = client.list_page(&token(), &RunListQuery::new(2)).await;
        if accepted {
            assert!(result.is_ok(), "{case}");
        } else {
            assert!(
                matches!(result, Err(CoordinatorClientError::Protocol { .. })),
                "{case}"
            );
        }
    }
}

#[tokio::test]
async fn invalid_list_cursors_are_refused_on_both_sides_of_the_wire() {
    let server = Server::new(json!({"runs":[]})).await;
    let client = server.client();
    for cursor in ["", "line\nbreak", &"x".repeat(4097)] {
        let mut query = RunListQuery::new(20);
        query.cursor = Some(cursor.into());
        assert!(matches!(
            client.list_page(&token(), &query).await,
            Err(CoordinatorClientError::InvalidRequest { .. })
        ));
    }
    assert_eq!(server.count(), 0);

    server.answer(
        200,
        "application/json",
        &json!({"runs":[status()],"nextCursor":"line\nbreak"}).to_string(),
    );
    assert!(matches!(
        client.list_page(&token(), &RunListQuery::new(1)).await,
        Err(CoordinatorClientError::Protocol { .. })
    ));
}

#[tokio::test]
async fn a_limit_outside_one_to_one_hundred_is_refused_before_io() {
    let server = Server::new(json!({"runs":[]})).await;
    let client = server.client();
    for limit in [0, 101, u32::MAX] {
        assert!(matches!(
            client.list(&token(), limit).await,
            Err(CoordinatorClientError::InvalidRequest { .. })
        ));
    }
    assert_eq!(server.count(), 0);
    for limit in [1, 100] {
        assert!(client.list(&token(), limit).await.is_ok());
    }
    assert_eq!(server.count(), 2);
}

#[tokio::test]
async fn an_invalid_retry_or_cancellation_reason_is_refused_before_io() {
    let mut cancelled = status();
    cancelled["cancelRequested"] = json!(true);
    let server = Server::new(cancelled).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    let missing_ref = reason(CoordinatorReasonCode::Other);
    assert!(matches!(
        client.retry_same(&token(), run, &missing_ref).await,
        Err(CoordinatorClientError::InvalidRequest { .. })
    ));
    assert!(matches!(
        client.cancel(&token(), run, &missing_ref).await,
        Err(CoordinatorClientError::InvalidRequest { .. })
    ));
    assert!(matches!(
        client.reconcile(&token(), run, &missing_ref).await,
        Err(CoordinatorClientError::InvalidRequest { .. })
    ));
    for reference in ["", "-INC-1", "INC 1", "contains\ncontrol", &"r".repeat(65)] {
        assert!(OperatorReference::parse(reference).is_err());
    }
    assert_eq!(server.count(), 0);
    assert!(client
        .cancel(
            &token(),
            run,
            &referenced_reason(CoordinatorReasonCode::Other, &"r".repeat(64)),
        )
        .await
        .is_ok());
    assert_eq!(server.count(), 1);
}

#[tokio::test]
async fn a_refused_listing_retry_or_cancellation_keeps_the_status_and_code() {
    let server = Server::new(status()).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    server.answer(400, PROBLEM_MEDIA, &problem(400, "request.invalid"));
    let error = client.list(&token(), 20).await.err().unwrap();
    assert!(
        matches!(&error, CoordinatorClientError::Problem { status: 400, code } if code == "request.invalid")
    );
    server.answer(409, PROBLEM_MEDIA, &problem(409, "retry.refused"));
    for error in [
        client
            .retry_same(
                &token(),
                run,
                &referenced_reason(CoordinatorReasonCode::ReceiverRecovered, "CHG-4821"),
            )
            .await
            .err()
            .unwrap(),
        client
            .cancel(
                &token(),
                run,
                &reason(CoordinatorReasonCode::RequestWithdrawn),
            )
            .await
            .err()
            .unwrap(),
    ] {
        assert!(
            matches!(&error, CoordinatorClientError::Problem { status: 409, code } if code == "retry.refused")
        );
        assert!(!error.is_outcome_unknown());
        assert!(!format!("{error:?} {error}").contains("canary"));
    }
    assert_eq!(server.count(), 3);
}

#[tokio::test]
async fn listing_retry_and_cancellation_are_never_resent() {
    let server = Server::new(status()).await;
    server.answer(503, PROBLEM_MEDIA, &problem(503, "service.unavailable"));
    let client = server.client_with_retries(2);
    let run = Uuid::parse_str(RUN).unwrap();
    assert!(client.list(&token(), 20).await.is_err());
    for error in [
        client
            .retry_same(&token(), run, &reason(CoordinatorReasonCode::ResponseLost))
            .await
            .err()
            .unwrap(),
        client
            .cancel(&token(), run, &reason(CoordinatorReasonCode::ResponseLost))
            .await
            .err()
            .unwrap(),
    ] {
        assert!(error.is_outcome_unknown());
    }
    assert_eq!(server.count(), 3, "each is sent exactly once");
}

#[tokio::test]
async fn a_lost_cancellation_reply_is_sent_once_and_left_unknown() {
    let server = Server::with_wait(status(), Duration::from_millis(250)).await;
    let client = CoordinatorClient::new(
        CoordinatorClientConfig::new_without_peer_policy(server.url.clone())
            .with_attempt_timeout(Duration::from_millis(70))
            .with_maximum_mutation_retries(2),
    )
    .unwrap();
    let run = Uuid::parse_str(RUN).unwrap();
    for error in [
        client
            .cancel(&token(), run, &reason(CoordinatorReasonCode::ResponseLost))
            .await
            .err()
            .unwrap(),
        client
            .retry_same(&token(), run, &reason(CoordinatorReasonCode::ResponseLost))
            .await
            .err()
            .unwrap(),
    ] {
        assert!(matches!(error, CoordinatorClientError::Transport { .. }));
        assert!(error.is_outcome_unknown());
    }
    assert_eq!(server.count(), 2, "neither is resent");
}

#[tokio::test]
async fn listing_retry_or_cancellation_answers_outside_the_request_are_refused() {
    let server = Server::new(status()).await;
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    server.answer(
        200,
        "application/json",
        &json!({"runs":[status(), status()]}).to_string(),
    );
    assert!(matches!(
        client.list(&token(), 1).await,
        Err(CoordinatorClientError::Protocol { .. })
    ));
    let mut other = status();
    other["runId"] = json!(Uuid::nil());
    for answer in [
        json!({"runId":Uuid::nil(),"status":"retry-scheduled"}),
        json!({"runId":RUN,"status":"scheduled"}),
    ] {
        server.answer(200, "application/json", &answer.to_string());
        assert!(matches!(
            client
                .retry_same(
                    &token(),
                    run,
                    &reason(CoordinatorReasonCode::ReceiverRecovered),
                )
                .await,
            Err(CoordinatorClientError::Protocol { .. })
        ));
    }
    server.answer(200, "application/json", &other.to_string());
    assert!(matches!(
        client
            .cancel(
                &token(),
                run,
                &reason(CoordinatorReasonCode::RequestWithdrawn),
            )
            .await,
        Err(CoordinatorClientError::Protocol { .. })
    ));
}

#[tokio::test]
async fn invalid_admission_and_recovery_fail_before_io() {
    let server = Server::new(status()).await;
    let client = server.client();
    for key in [
        "",
        "contains\tcontrol",
        "contains space",
        "injected\r\nheader",
        "mañana",
        &"a".repeat(257),
    ] {
        assert!(matches!(
            client.start(&token(), key, &request()).await,
            Err(CoordinatorClientError::InvalidRequest {
                reason: "Idempotency-Key must contain 1 to 256 visible ASCII characters",
            })
        ));
    }
    let mut input = request();
    input.workflow = "../other".into();
    assert!(client.start(&token(), "key", &input).await.is_err());
    input = request();
    input.input = json!({"tooMuch":"x".repeat(65_536)});
    assert!(client.start(&token(), "key", &input).await.is_err());
    assert!(matches!(
        client
            .reconcile(
                &token(),
                Uuid::parse_str(RUN).unwrap(),
                &reason(CoordinatorReasonCode::Other),
            )
            .await,
        Err(CoordinatorClientError::InvalidRequest { .. })
    ));
    assert_eq!(server.count(), 0);
}

#[tokio::test]
async fn problems_are_product_owned_and_prose_is_never_released() {
    let server = Server::new(status()).await;
    for (code, status) in [
        ("authentication.refused", 401),
        ("operation.not-authorized", 403),
        ("run.not-visible", 404),
        ("idempotency.key-reused", 409),
        ("service.unavailable", 503),
    ] {
        server.answer(status, PROBLEM_MEDIA, &problem(status, code));
        let error = server
            .client_with_retries(0)
            .start(&token(), "key", &request())
            .await
            .err()
            .unwrap();
        assert_eq!(error.is_outcome_unknown(), status >= 500);
        assert!(!format!("{error:?} {error}").contains("canary"));
        assert!(
            matches!(error, CoordinatorClientError::Problem { status: s, code:c } if s == status && c == code)
        );
    }
    assert_eq!(
        server.count(),
        5,
        "a disabled retry sends once, even after a 503"
    );
}

#[tokio::test]
async fn a_problem_keeps_the_answered_status_and_code_without_a_client_side_status_table() {
    let server = Server::new(status()).await;
    server.answer(403, PROBLEM_MEDIA, &problem(403, "idempotency.key-reused"));
    let error = server
        .client()
        .start(&token(), "key", &request())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, CoordinatorClientError::Problem { status: 403, code } if code == "idempotency.key-reused")
    );
    assert!(!error.is_outcome_unknown());
    assert_eq!(server.count(), 1, "a 4xx refusal is never resent");
}

#[tokio::test]
async fn a_flow_the_deployment_does_not_serve_is_refused_once_with_a_known_outcome() {
    let server = Server::new(status()).await;
    server.answer(404, PROBLEM_MEDIA, &problem(404, "workflow.not-served"));
    let error = server
        .client()
        .start(&token(), "key", &request())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, CoordinatorClientError::Problem { status: 404, code } if code == "workflow.not-served")
    );
    assert!(!error.is_outcome_unknown());
    assert!(!format!("{error:?} {error}").contains("canary"));
    assert_eq!(server.count(), 1, "an absent workflow is never resent");
}

#[tokio::test]
async fn a_run_of_a_flow_outside_the_caller_policy_reads_as_absent_on_every_run_action() {
    let server = Server::new(status()).await;
    server.answer(404, PROBLEM_MEDIA, &problem(404, "run.not-visible"));
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    for error in [
        client.status(&token(), run).await.err().unwrap(),
        client.inspect(&token(), run).await.err().unwrap(),
        client
            .reconcile(&token(), run, &reason(CoordinatorReasonCode::ResponseLost))
            .await
            .err()
            .unwrap(),
        client
            .retry_same(&token(), run, &reason(CoordinatorReasonCode::ResponseLost))
            .await
            .err()
            .unwrap(),
        client
            .cancel(
                &token(),
                run,
                &reason(CoordinatorReasonCode::RequestWithdrawn),
            )
            .await
            .err()
            .unwrap(),
    ] {
        assert!(
            matches!(&error, CoordinatorClientError::Problem { status: 404, code } if code == "run.not-visible")
        );
        assert!(!error.is_outcome_unknown());
    }
    assert_eq!(server.count(), 5, "each is sent exactly once");
}

/// A problem document as the runtime answers it, with prose the client must
/// never release.
fn problem_document(status: u16, code: &str) -> Value {
    json!({
        "type": format!(
            "https://id.registrystack.org/problems/registry-coordinator/{}",
            code.replace('.', "/")
        ),
        "title": "sensitive-canary title",
        "status": status,
        "detail": "sensitive-canary detail",
        "code": code,
        "traceId": TRACE,
    })
}
fn problem(status: u16, code: &str) -> String {
    problem_document(status, code).to_string()
}

#[tokio::test]
async fn an_unknown_admission_outcome_is_resent_under_the_same_key_and_body() {
    let server = Server::new(status()).await;
    server.script(&[(503, &problem(503, "service.unavailable"))]);
    let outcome = server
        .client()
        .start(&token(), "event-start-original", &request())
        .await
        .unwrap();
    assert_eq!(outcome.value.run_id.to_string(), RUN);
    let seen = server.fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for attempt in seen.iter() {
        assert_eq!(attempt.0, Method::POST);
        assert_eq!(attempt.1, "/deployment/v1/runs");
        assert_eq!(attempt.2.as_deref(), Some("event-start-original"));
        assert_eq!(attempt.3, seen[0].3);
    }
}

#[tokio::test]
async fn admission_resends_at_most_the_configured_count_and_keeps_the_outcome_unknown() {
    for (retries, sent) in [(0, 1), (1, 2), (2, 3)] {
        let server = Server::new(status()).await;
        server.answer(503, PROBLEM_MEDIA, &problem(503, "service.unavailable"));
        let error = server
            .client_with_retries(retries)
            .start(&token(), "key", &request())
            .await
            .err()
            .unwrap();
        assert!(error.is_outcome_unknown());
        assert!(matches!(
            error,
            CoordinatorClientError::Problem { status: 503, .. }
        ));
        assert_eq!(server.count(), sent, "{retries} retries");
    }
    let server = Server::new(status()).await;
    server.answer(
        503,
        PROBLEM_MEDIA,
        &problem(503, "audit.response-unavailable"),
    );
    server
        .client()
        .start(&token(), "key", &request())
        .await
        .err();
    assert_eq!(server.count(), 3, "two retries by default");
}

#[tokio::test]
async fn a_refusal_after_an_unknown_admission_outcome_keeps_the_outcome_unknown() {
    let server = Server::new(status()).await;
    server.script(&[
        (503, &problem(503, "service.unavailable")),
        (409, &problem(409, "idempotency.key-reused")),
    ]);
    let error = server
        .client()
        .start(&token(), "key", &request())
        .await
        .err()
        .unwrap();
    assert!(error.is_outcome_unknown());
    assert!(matches!(
        error,
        CoordinatorClientError::Problem { status: 503, .. }
    ));
    assert_eq!(server.count(), 2);
}

#[tokio::test]
async fn an_answer_that_would_repeat_unchanged_is_not_resent() {
    let server = Server::new(status()).await;
    let mut other = status();
    other["workflow"] = json!("other-workflow");
    server.answer(200, "application/json", &other.to_string());
    let error = server
        .client()
        .start(&token(), "key", &request())
        .await
        .err()
        .unwrap();
    assert!(error.is_outcome_unknown());
    assert!(matches!(
        error,
        CoordinatorClientError::Protocol { status: 200, .. }
    ));
    assert_eq!(server.count(), 1);
}

#[tokio::test]
async fn reads_and_reconciliation_are_never_resent() {
    let server = Server::new(status()).await;
    server.answer(503, PROBLEM_MEDIA, &problem(503, "service.unavailable"));
    let client = server.client();
    let run = Uuid::parse_str(RUN).unwrap();
    assert!(client.status(&token(), run).await.is_err());
    assert!(client.inspect(&token(), run).await.is_err());
    assert!(client
        .reconcile(&token(), run, &reason(CoordinatorReasonCode::ResponseLost))
        .await
        .is_err());
    assert_eq!(server.count(), 3);
}

#[tokio::test]
async fn a_problem_with_a_pointer_preserves_the_code_and_discards_the_pointer() {
    let server = Server::new(status()).await;
    let mut document = problem_document(400, "event.invalid");
    document["pointer"] = json!("/sensitive-canary");
    server.answer(400, PROBLEM_MEDIA, &document.to_string());

    let error = server
        .client()
        .status(&token(), Uuid::parse_str(RUN).unwrap())
        .await
        .err()
        .expect("the event problem is a refusal");
    assert!(matches!(
        &error,
        CoordinatorClientError::Problem { status: 400, code } if code == "event.invalid"
    ));
    assert!(!format!("{error:?}").contains("sensitive-canary"));
}

#[tokio::test]
async fn malformed_ambiguous_redirected_or_wrong_run_answers_are_refused() {
    let server = Server::new(status()).await;
    let mut other = status();
    other["runId"] = json!(Uuid::nil());
    let mut duplicate = status().to_string();
    duplicate.insert_str(1, "\"state\":\"done\",");
    let altered = |member: &str, value: Value| {
        let mut document = problem_document(404, "run.not-visible");
        document[member] = value;
        document.to_string()
    };
    // Casework answers the same code under its own type.
    let mut foreign = problem_document(404, "request.not-found");
    foreign["type"] =
        json!("https://id.registrystack.org/problems/registry-casework/request/not-found");
    let mut duplicate_problem = problem(404, "run.not-visible");
    duplicate_problem.insert_str(1, "\"code\":\"run.not-visible\",");
    let cases = [
        (404, PROBLEM_MEDIA, altered("pointer", json!(null))),
        (404, PROBLEM_MEDIA, altered("pointer", json!(17))),
        (200, "application/json", duplicate),
        (200, "text/html", status().to_string()),
        (302, "application/json", status().to_string()),
        (200, "application/json", other.to_string()),
        // A problem is only ever the exact problem media type.
        (404, "application/json", problem(404, "run.not-visible")),
        (404, PROBLEM_MEDIA, duplicate_problem),
        (
            404,
            PROBLEM_MEDIA,
            json!({"code":"run.not-visible","message":"refused"}).to_string(),
        ),
        (404, PROBLEM_MEDIA, altered("code", json!("secret value"))),
        (404, PROBLEM_MEDIA, altered("code", json!("run-absent"))),
        // The document's status, type and trace must agree with the answer.
        (404, PROBLEM_MEDIA, altered("status", json!(409))),
        (404, PROBLEM_MEDIA, foreign.to_string()),
        (
            404,
            PROBLEM_MEDIA,
            altered("traceId", json!("0af7651916cd43dd8448eb211c80319c")),
        ),
    ];
    let sent = cases.len();
    for (code, media, bytes) in cases {
        server.answer(code, media, &bytes);
        let answer = server
            .client()
            .status(&token(), Uuid::parse_str(RUN).unwrap())
            .await;
        assert!(
            matches!(answer, Err(CoordinatorClientError::Protocol { .. })),
            "{code} {media} {bytes}"
        );
    }
    assert_eq!(server.count(), sent, "a redirect was never followed");
    server.answer(200, "application/json", &status().to_string());
    let bounded = CoordinatorClient::new(
        CoordinatorClientConfig::new_without_peer_policy(server.url.clone())
            .with_maximum_response_bytes(64),
    )
    .unwrap();
    assert!(matches!(
        bounded
            .status(&token(), Uuid::parse_str(RUN).unwrap())
            .await,
        Err(CoordinatorClientError::Transport { .. })
    ));
}

#[tokio::test]
async fn a_problem_member_a_later_deployment_added_is_ignored_and_not_retained() {
    let server = Server::new(status()).await;
    let mut document = problem_document(404, "run.not-visible");
    document["suggestedAction"] = json!("secret-recovery-canary");
    server.answer(404, PROBLEM_MEDIA, &document.to_string());
    let error = server
        .client()
        .status(&token(), Uuid::parse_str(RUN).unwrap())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, CoordinatorClientError::Problem { status: 404, code } if code == "run.not-visible")
    );
    assert!(!format!("{error:?}").contains("secret-recovery-canary"));
}

#[tokio::test]
async fn a_lost_admission_reply_is_unknown_and_resent_under_the_original_key() {
    let server = Server::with_wait(status(), Duration::from_millis(250)).await;
    let client = CoordinatorClient::new(
        CoordinatorClientConfig::new_without_peer_policy(server.url.clone())
            .with_attempt_timeout(Duration::from_millis(70))
            .with_maximum_mutation_retries(1),
    )
    .unwrap();
    let error = client
        .start(&token(), "original", &request())
        .await
        .err()
        .unwrap();
    assert!(error.is_outcome_unknown());
    assert!(matches!(error, CoordinatorClientError::Transport { .. }));
    let seen = server.fixture.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen
        .iter()
        .all(|attempt| attempt.2.as_deref() == Some("original")));
}

#[test]
fn config_bounds_and_debug_do_not_expose_configured_values() {
    let config = CoordinatorClientConfig::new_without_peer_policy(
        Url::parse("https://private-canary.example/secret-canary").unwrap(),
    )
    .with_user_agent("agent-canary")
    .with_trusted_root_certificates(b"certificate-canary".to_vec());
    assert!(!format!("{config:?}").contains("canary"));
    for url in [
        "http://remote.example",
        "https://user:secret@example.test",
        "https://example.test?token=secret",
        "https://example.test#secret",
    ] {
        assert!(
            CoordinatorClient::new(CoordinatorClientConfig::new_without_peer_policy(
                Url::parse(url).unwrap()
            ))
            .is_err()
        );
    }
    let url = Url::parse("https://example.test").unwrap();
    assert!(CoordinatorClient::new(
        CoordinatorClientConfig::new_without_peer_policy(url.clone())
            .with_attempt_timeout(Duration::ZERO)
    )
    .is_err());
    assert!(CoordinatorClient::new(
        CoordinatorClientConfig::new_without_peer_policy(url.clone())
            .with_maximum_response_bytes(0)
    )
    .is_err());
    assert!(matches!(
        CoordinatorClient::new(
            CoordinatorClientConfig::new_without_peer_policy(url.clone())
                .with_maximum_mutation_retries(3)
        ),
        Err(CoordinatorClientError::Configuration { .. })
    ));
    for retries in 0..=2 {
        assert!(CoordinatorClient::new(
            CoordinatorClientConfig::new_without_peer_policy(url.clone())
                .with_maximum_mutation_retries(retries)
        )
        .is_ok());
    }
}

#[test]
fn recovery_deserialization_preserves_optional_operation_and_rejects_missing_block_reason() {
    use registry_coordinator_client::RecoveryStatus;

    for document in [
        json!({"retryAllowed": true, "reason": null}),
        json!({"retryAllowed": false, "reason": "not-recoverable", "operation": null}),
        json!({"retryAllowed": true, "reason": null, "extra": 1}),
    ] {
        assert!(serde_json::from_value::<RecoveryStatus>(document).is_ok());
    }
    for document in [
        json!({"retryAllowed": false}),
        json!({"retryAllowed": false, "reason": null}),
        json!({"retryAllowed": true, "reason": "not-recoverable"}),
        json!({"retryAllowed": false, "reason": "unknown-reason"}),
        json!({"retryAllowed": true, "reason": null, "nextAction": "reconcile"}),
    ] {
        assert!(serde_json::from_value::<RecoveryStatus>(document).is_err());
    }
}

#[test]
fn operation_identity_refuses_a_zero_version() {
    use registry_coordinator_client::OperationIdentity;

    let mut operation = inspection()["recovery"]["operation"].clone();
    assert!(serde_json::from_value::<OperationIdentity>(operation.clone()).is_ok());
    operation["version"] = json!(0);
    assert!(serde_json::from_value::<OperationIdentity>(operation).is_err());
}

#[test]
fn dto_contract_tracks_the_runtime_generated_schema() {
    let api: Value = serde_json::from_str(include_str!(
        "../../../products/coordinator/generated/openapi/coordinator.openapi.json"
    ))
    .unwrap();
    let schemas = &api["components"]["schemas"];
    for (name, value) in [
        ("RunStatus", status()),
        ("RunInspection", inspection()),
        (
            "RunList",
            json!({"runs":[status()],"nextCursor":"opaque-next"}),
        ),
        ("RetryScheduled", retry_scheduled()),
    ] {
        for field in schemas[name]["required"].as_array().unwrap() {
            assert!(
                value.get(field.as_str().unwrap()).is_some(),
                "missing {name} field {field}"
            );
        }
    }
    // The DTOs ignore unknown members, so this check is what makes a property
    // the runtime adds reach the client in the same change.
    let properties = |schema: &Value| -> Vec<String> {
        let mut names: Vec<_> = schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    };
    let fields = |value: &Value| -> Vec<String> {
        let mut names: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
        names.sort();
        names
    };
    let mut event_problem = problem_document(400, "event.invalid");
    event_problem["pointer"] = json!("/subject");
    event_problem["failedCheck"] = json!("sensitive-canary check");
    let mut closed_message = inspection_with_work()["reminders"][0].clone();
    closed_message["resolvedAt"] = json!("2026-10-10T12:04:00Z");
    closed_message["resolvedBy"] = json!("person");
    let mut checked = inspection_with_work();
    checked["receiptCheck"] = json!({"result":"unavailable","lasting":true});
    checked["recovery"]["repeatableUntil"] = json!("2026-10-10T12:04:00Z");
    for (schema, value) in [
        (&schemas["RunStatus"], status()),
        (&schemas["RunInspection"], checked.clone()),
        (
            &schemas["RunInspection"]["properties"]["receiptCheck"],
            checked["receiptCheck"].clone(),
        ),
        (
            &schemas["RunInspection"]["properties"]["followUp"],
            resolved_handover()["followUp"].clone(),
        ),
        (
            &schemas["RunInspection"]["properties"]["reminders"]["items"],
            closed_message,
        ),
        (&schemas["StepStatus"], held_step()),
        (
            &schemas["RunInspection"]["properties"]["recovery"],
            checked["recovery"].clone(),
        ),
        (
            &schemas["OperationIdentity"],
            inspection()["recovery"]["operation"].clone(),
        ),
        (
            &schemas["RunList"],
            json!({"runs":[status()],"nextCursor":"opaque-next"}),
        ),
        (&schemas["RetryScheduled"], retry_scheduled()),
        (&schemas["RunHistory"], history()),
        (&schemas["HistoryEntry"], history()["items"][0].clone()),
        (&schemas["RunCounts"], counts()),
        (&schemas["RunGroup"], counts()["groups"][0].clone()),
        (
            &schemas["RunGroup"]["properties"]["waiting"],
            counts()["groups"][0]["waiting"].clone(),
        ),
        (
            &schemas["OfficeWorkCount"],
            counts()["officeWork"][0].clone(),
        ),
        (&schemas["Problem"], event_problem),
    ] {
        assert_eq!(properties(schema), fields(&value));
    }
    // Every code these fixtures answer is one the runtime can return, under
    // the type the runtime pins for it.
    let problem_schema = &schemas["Problem"]["properties"];
    for code in [
        "audit.response-unavailable",
        "authentication.refused",
        "workflow.not-served",
        "idempotency.key-reused",
        "operation.not-authorized",
        "request.invalid",
        "retry.refused",
        "run.not-visible",
        "service.unavailable",
    ] {
        let document = problem_document(400, code);
        assert!(
            problem_schema["code"]["enum"]
                .as_array()
                .unwrap()
                .contains(&document["code"]),
            "{code}"
        );
        assert!(
            problem_schema["type"]["enum"]
                .as_array()
                .unwrap()
                .contains(&document["type"]),
            "{code}"
        );
    }
    let _: registry_coordinator_client::RunStatus = serde_json::from_value(status()).unwrap();
    let _: registry_coordinator_client::RunInspection =
        serde_json::from_value(inspection()).unwrap();
    let _: registry_coordinator_client::RunList =
        serde_json::from_value(json!({"runs":[status()]})).unwrap();
    let _: registry_coordinator_client::RetryScheduled =
        serde_json::from_value(retry_scheduled()).unwrap();
}

fn held_step() -> Value {
    let mut step = inspection()["steps"][0].clone();
    step["failureCode"] = json!("in-force-ambiguous");
    step["connection"] = json!("applications");
    step["holdDetail"] = json!({"date":"2026-06-05","recordIds":["licence-a1","licence-a2"]});
    step
}

#[test]
fn a_held_step_names_the_records_in_force_and_the_date() {
    let step: registry_coordinator_client::StepStatus =
        serde_json::from_value(held_step()).unwrap();
    let detail = step.hold_detail.as_ref().unwrap();
    assert_eq!(detail.date, "2026-06-05");
    assert_eq!(detail.record_ids, ["licence-a1", "licence-a2"]);
    assert_eq!(serde_json::to_value(&step).unwrap(), held_step());
    let plain: registry_coordinator_client::StepStatus =
        serde_json::from_value(inspection()["steps"][0].clone()).unwrap();
    assert!(plain.hold_detail.is_none());
    assert!(serde_json::to_value(&plain)
        .unwrap()
        .get("holdDetail")
        .is_none());
    let mut extra = held_step();
    extra["holdDetail"]["value"] = json!("x");
    let extra: registry_coordinator_client::StepStatus = serde_json::from_value(extra).unwrap();
    assert_eq!(serde_json::to_value(&extra).unwrap(), held_step());
}

#[test]
fn run_and_step_status_carry_the_failure_path_a_refused_call_input_names() {
    let long_path = format!("/{}", "x".repeat(512));
    for (member, expected) in [
        (Some(json!("/recordId")), Some("/recordId")),
        (Some(json!("")), Some("")),
        (Some(json!("/")), Some("/")),
        (Some(json!("//")), Some("//")),
        (Some(json!("/a~1b/~0c/~01")), Some("/a~1b/~0c/~01")),
        (
            Some(json!("/設備/line\nbreak/\u{0}")),
            Some("/設備/line\nbreak/\u{0}"),
        ),
        (Some(json!(long_path)), Some(long_path.as_str())),
        (Some(Value::Null), None),
        (None, None),
    ] {
        let mut run = status();
        let mut step = inspection()["steps"][0].clone();
        run.as_object_mut().unwrap().remove("failurePath");
        step.as_object_mut().unwrap().remove("failurePath");
        if let Some(member) = member {
            run["failurePath"] = member.clone();
            step["failurePath"] = member;
        }
        let run: registry_coordinator_client::RunStatus = serde_json::from_value(run).unwrap();
        let step: registry_coordinator_client::StepStatus = serde_json::from_value(step).unwrap();
        assert_eq!(run.failure_path.as_deref(), expected);
        assert_eq!(step.failure_path.as_deref(), expected);
    }
}

#[test]
fn run_status_carries_the_current_step_label_and_accepts_a_server_without_it() {
    for (member, expected) in [
        (
            Some(json!("Notify the applicant")),
            Some("Notify the applicant"),
        ),
        (Some(json!("")), Some("")),
        (Some(Value::Null), None),
        (None, None),
    ] {
        let mut run = status();
        run.as_object_mut().unwrap().remove("stepLabel");
        if let Some(member) = member {
            run["stepLabel"] = member;
        }
        let run: registry_coordinator_client::RunStatus = serde_json::from_value(run).unwrap();
        assert_eq!(run.step_label.as_deref(), expected);
        assert_eq!(
            serde_json::to_value(&run).unwrap()["stepLabel"],
            expected.map_or(Value::Null, |label| json!(label))
        );
    }
    let mut run = status();
    run["stepLabel"] = json!(7);
    assert!(serde_json::from_value::<registry_coordinator_client::RunStatus>(run).is_err());
}

#[test]
fn run_status_carries_the_responsible_office_and_accepts_a_server_without_it() {
    for (member, expected) in [
        (Some(json!("permits")), Some("permits")),
        (Some(Value::Null), None),
        (None, None),
    ] {
        let mut run = status();
        run.as_object_mut().unwrap().remove("office");
        if let Some(member) = member {
            run["office"] = member;
        }
        let run: registry_coordinator_client::RunStatus = serde_json::from_value(run).unwrap();
        assert_eq!(run.office.as_deref(), expected);
        assert_eq!(
            serde_json::to_value(&run).unwrap()["office"],
            json!(expected)
        );
    }
}

#[test]
fn a_closed_handover_says_whether_a_service_or_a_person_closed_it() {
    use registry_coordinator_client::{ResolvedBy, RunInspection, RunStatus};
    for (by, expected) in [
        ("service", ResolvedBy::Service),
        ("person", ResolvedBy::Person),
    ] {
        let mut data = resolved_handover();
        data["followUp"]["resolvedBy"] = json!(by);
        data["run"]["followUpResolvedBy"] = json!(by);
        let read: RunInspection = serde_json::from_value(data.clone()).unwrap();
        assert_eq!(read.run.follow_up_resolved_by, Some(expected));
        assert_eq!(read.follow_up.as_ref().unwrap().resolved_by, Some(expected));
        assert_eq!(serde_json::to_value(read).unwrap(), data);
    }
    // A server without the member, and work that is still open.
    let mut data = resolved_handover();
    data["followUp"]
        .as_object_mut()
        .unwrap()
        .remove("resolvedBy");
    let read: RunInspection = serde_json::from_value(data).unwrap();
    assert_eq!(read.follow_up.unwrap().resolved_by, None);
    let mut run = status();
    run.as_object_mut().unwrap().remove("followUpResolvedBy");
    let read: RunStatus = serde_json::from_value(run).unwrap();
    assert_eq!(read.follow_up_resolved_by, None);
    // Another word is not read as either.
    let mut data = resolved_handover();
    data["followUp"]["resolvedBy"] = json!("nobody");
    assert!(serde_json::from_value::<RunInspection>(data).is_err());
}

#[test]
fn run_status_carries_the_revision_finding_and_accepts_a_server_without_it() {
    for (member, expected) in [
        (
            Some(json!("revision-before-request")),
            Some("revision-before-request"),
        ),
        (Some(Value::Null), None),
        (None, None),
    ] {
        let mut run = status();
        run.as_object_mut().unwrap().remove("revisionFinding");
        if let Some(member) = member {
            run["revisionFinding"] = member;
        }
        let run: registry_coordinator_client::RunStatus = serde_json::from_value(run).unwrap();
        assert_eq!(run.revision_finding.as_deref(), expected);
    }
}

#[test]
fn run_status_carries_the_stop_time_and_accepts_a_server_without_it() {
    let mut run = status();
    run["state"] = json!("failed");
    run["stoppedAt"] = json!("2026-10-10T12:03:00Z");
    let stopped: registry_coordinator_client::RunStatus =
        serde_json::from_value(run.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(stopped.stopped_at).unwrap(),
        "2026-10-10T12:03:00Z"
    );
    run.as_object_mut().unwrap().remove("stoppedAt");
    let run: registry_coordinator_client::RunStatus = serde_json::from_value(run).unwrap();
    assert_eq!(run.stopped_at, None);
}

#[tokio::test]
async fn workflow_contract_discovery_is_one_confined_read_with_a_revision_pin() {
    let contract = json!({"workflow":"nursing-notice", "workflowRevision":request().workflow_revision, "input":{"type":"object"}, "outcomes":{"sent":{"type":"object"}}});
    let server = Server::new(contract.clone()).await;
    let client = server.client();
    let found = client.workflow(&token(), "nursing-notice").await.unwrap();
    assert_eq!(found.value.workflow_revision, request().workflow_revision);
    {
        let seen = server.fixture.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, Method::GET);
        assert_eq!(seen[0].1, "/deployment/v1/workflows/nursing-notice");
        assert!(seen[0].2.is_none());
        assert!(seen[0].3.is_empty());
    }
    assert!(client.workflow(&token(), "../elsewhere").await.is_err());
    assert_eq!(server.count(), 1);
    for (member, value) in [
        ("workflow", json!("other-workflow")),
        ("workflowRevision", json!("author-version-1")),
        ("outcomes", json!({})),
    ] {
        let mut malformed = contract.clone();
        malformed[member] = value;
        server.answer(200, "application/json", &malformed.to_string());
        assert!(matches!(
            client.workflow(&token(), "nursing-notice").await,
            Err(CoordinatorClientError::Protocol { .. })
        ));
    }
}

/// A minor release may add response members, so the client ignores every
/// member it does not recognise, at any depth, and keeps none of it.
#[tokio::test]
async fn responses_ignore_members_the_client_does_not_recognise() {
    use registry_coordinator_client::StepStatus;

    const CANARY: &str = "unrecognised-canary";
    let added = |mut value: Value| {
        value["addedLater"] = json!(CANARY);
        value
    };
    let run = Uuid::parse_str(RUN).unwrap();
    let server = Server::new(added(status())).await;
    let client = server.client();

    let started = client.start(&token(), "pin-key", &request()).await.unwrap();
    assert_eq!(serde_json::to_value(&started.value).unwrap(), status());
    let read = client.status(&token(), run).await.unwrap();
    assert_eq!(serde_json::to_value(&read.value).unwrap(), status());

    let mut cancelled = status();
    cancelled["cancelRequested"] = json!(true);
    server.answer(
        200,
        "application/json",
        &added(cancelled.clone()).to_string(),
    );
    let receipt = client
        .cancel(
            &token(),
            run,
            &reason(CoordinatorReasonCode::RequestWithdrawn),
        )
        .await
        .unwrap();
    assert_eq!(serde_json::to_value(&receipt.value).unwrap(), cancelled);

    let page = json!({"runs":[status()],"nextCursor":"opaque-next"});
    let mut extended = added(page.clone());
    extended["runs"][0] = added(status());
    server.answer(200, "application/json", &extended.to_string());
    let listed = client.list(&token(), 1).await.unwrap();
    assert_eq!(serde_json::to_value(&listed.value).unwrap(), page);

    let observation = json!({"state":"submitted","turn":"official","submissionVersion":2,"observedAt":"2026-10-10T12:02:00Z","stateSince":"2026-10-10T12:01:00Z"});
    let mut waiting = wait("notify");
    waiting["lastObservation"] = observation;
    let mut document = inspection();
    document["steps"] = json!([
        step("send", "delivered", false),
        step("notify", "pending", false)
    ]);
    document["effects"] = json!([effect("send", "accepted")]);
    document["waits"] = json!([waiting]);
    let mut extended = added(document.clone());
    extended["run"] = added(document["run"].clone());
    extended["steps"][0] = added(document["steps"][0].clone());
    extended["effects"][0] = added(document["effects"][0].clone());
    extended["effects"][0]["operation"] = added(document["effects"][0]["operation"].clone());
    extended["waits"][0] = added(document["waits"][0].clone());
    extended["waits"][0]["lastObservation"]["applicant"] = json!(CANARY);
    extended["recovery"] = added(document["recovery"].clone());
    extended["recovery"]["operation"] = added(document["recovery"]["operation"].clone());
    server.answer(200, "application/json", &extended.to_string());
    let inspected = client.inspect(&token(), run).await.unwrap();
    assert_eq!(serde_json::to_value(&inspected.value).unwrap(), document);

    let mut held = added(held_step());
    held["holdDetail"]["addedLater"] = json!(CANARY);
    let held = serde_json::from_value::<StepStatus>(held).unwrap();
    assert_eq!(serde_json::to_value(&held).unwrap(), held_step());

    server.answer(
        200,
        "application/json",
        &added(retry_scheduled()).to_string(),
    );
    let scheduled = client
        .retry_same(
            &token(),
            run,
            &referenced_reason(CoordinatorReasonCode::ReceiverRecovered, "CHG-4821"),
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&scheduled.value).unwrap(),
        retry_scheduled()
    );

    let contract = json!({"workflow":"nursing-notice", "workflowRevision":request().workflow_revision,
        "input":{"type":"object"}, "outcomes":{"sent":{"type":"object"}}});
    server.answer(
        200,
        "application/json",
        &added(contract.clone()).to_string(),
    );
    let discovered = client.workflow(&token(), "nursing-notice").await.unwrap();
    assert_eq!(serde_json::to_value(&discovered.value).unwrap(), contract);
}

#[tokio::test]
async fn workflow_contract_never_surfaces_a_review_policy_member() {
    let contract = json!({"workflow":"nursing-notice", "workflowRevision":request().workflow_revision,
        "input":{"type":"object"}, "outcomes":{"sent":{"type":"object"}}});
    let mut answered = contract.clone();
    answered["reviewPolicy"] =
        json!({"id":"nursing-notice","version":"pilot-1","digest":request().workflow_revision});
    let server = Server::new(answered).await;
    let client = server.client();
    let discovered = client.workflow(&token(), "nursing-notice").await.unwrap();
    assert_eq!(serde_json::to_value(&discovered.value).unwrap(), contract);
}

#[tokio::test]
async fn admission_revision_is_required_before_io_and_bound_to_the_answer() {
    let server = Server::new(status()).await;
    let client = server.client();
    for revision in [
        "".into(),
        "1".into(),
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "0".repeat(63)),
    ] {
        let mut input = request();
        input.workflow_revision = revision;
        assert!(matches!(
            client.start(&token(), "pin-key", &input).await,
            Err(CoordinatorClientError::InvalidRequest { .. })
        ));
    }
    assert_eq!(server.count(), 0);
    let mut other = status();
    other["workflowRevision"] = json!(format!("sha256:{}", "1".repeat(64)));
    server.answer(200, "application/json", &other.to_string());
    let client = CoordinatorClient::new(
        CoordinatorClientConfig::new_without_peer_policy(server.url.clone())
            .with_maximum_mutation_retries(0),
    )
    .unwrap();
    assert!(matches!(
        client.start(&token(), "pin-key", &request()).await,
        Err(CoordinatorClientError::Protocol { .. })
    ));
    assert_eq!(server.count(), 1);
}

#[tokio::test]
async fn inspection_preserves_minimized_effects_and_waits_without_keeping_correlation_payloads() {
    const CANARY: &str = "protected-correlation-canary";
    let mut document = inspection();
    document["steps"].as_array_mut().unwrap().extend([
        step("submit", "delivered", false),
        step("observe", "pending", false),
    ]);
    document["effects"] = json!([{"step":"submit","operation":document["recovery"]["operation"],"operationRevision":request().workflow_revision,"state":"accepted"}]);
    document["waits"] = json!([{"step":"observe","acceptedStep":"submit","completion":"result","completionRevision":request().workflow_revision,"timeoutAt":"2026-10-10T12:05:00Z","nextObservationAt":null,"notBefore":"2026-10-10T12:01:00Z","minimumIntervalSeconds":30,"observations":1,"observationLimit":10}]);
    let server = Server::new(document.clone()).await;
    let value = server
        .client()
        .inspect(&token(), RUN.parse().unwrap())
        .await
        .unwrap()
        .value;
    assert_eq!(
        value.effects[0].state,
        registry_coordinator_client::EffectState::Accepted
    );
    assert_eq!(value.waits[0].accepted_step, "submit");
    assert_eq!(value.waits[0].observation_limit, 10);
    assert!(value.waits[0].next_observation_at.is_none());
    let minimized = serde_json::to_value(&value).unwrap();
    assert_eq!(minimized, document);
    let mut correlated = document.clone();
    correlated["waits"][0]["correlation"] = json!(CANARY);
    server.answer(200, "application/json", &correlated.to_string());
    let value = server
        .client()
        .inspect(&token(), RUN.parse().unwrap())
        .await
        .unwrap()
        .value;
    let kept = serde_json::to_value(&value).unwrap();
    assert_eq!(kept, document, "the correlation payload is dropped");
    assert!(!kept.to_string().contains(CANARY));
}

#[tokio::test]
async fn inspection_wait_budgets_are_validated_for_inspect_and_reconcile() {
    let server = Server::new(inspection()).await;
    let client = server.client();
    for (interval, observations, limit, valid) in [
        (30, 0, 1, true),
        (86_400, 1, 1, true),
        (900, 9, 10, true),
        (29, 0, 1, false),
        (0, 0, 1, false),
        (86_401, 0, 1, false),
        (u32::MAX, 0, 1, false),
        (30, 0, 0, false),
        (30, 11, 10, false),
        (30, u32::MAX, 1, false),
    ] {
        let mut document = inspection();
        document["steps"]
            .as_array_mut()
            .unwrap()
            .push(step("observe", "pending", false));
        document["waits"] = json!([{
            "step": "observe", "acceptedStep": "submit", "completion": "result",
            "completionRevision": request().workflow_revision,
            "timeoutAt": "2026-10-10T12:05:00Z", "nextObservationAt": null,
            "notBefore": "2026-10-10T12:01:00Z",
            "minimumIntervalSeconds": interval, "observations": observations,
            "observationLimit": limit
        }]);
        server.answer(200, "application/json", &document.to_string());
        for reconcile in [false, true] {
            let before = server.count();
            let result = if reconcile {
                client
                    .reconcile(
                        &token(),
                        RUN.parse().unwrap(),
                        &reason(CoordinatorReasonCode::ResponseLost),
                    )
                    .await
            } else {
                client.inspect(&token(), RUN.parse().unwrap()).await
            };
            if valid {
                let wait = result.unwrap().value.waits.remove(0);
                assert_eq!(wait.minimum_interval_seconds, interval);
                assert_eq!(wait.observations, observations);
                assert_eq!(wait.observation_limit, limit);
            } else {
                let error = result
                    .err()
                    .expect("impossible wait budget must be refused");
                assert!(matches!(
                    error,
                    CoordinatorClientError::Protocol {
                        status: 200,
                        failure: registry_coordinator_client::CoordinatorProtocolFailure::Body,
                    }
                ));
                assert!(error.is_outcome_unknown());
                assert!(!error.to_string().contains("fixture-token"));
            }
            assert_eq!(
                server.count(),
                before + 1,
                "inspection and recovery never resend"
            );
        }
    }
}

#[test]
fn cancel_confirmation_decodes_only_named_fields() {
    let object = json!({"step":"notify","generation":2,"held":false});
    let expected: ExpectedCancel = serde_json::from_value(object.clone()).unwrap();
    assert_eq!(serde_json::to_value(expected).unwrap(), object);
    for invalid in [
        json!(["notify", 2, false]),
        json!({"step":"notify","generation":2}),
        json!({"step":"notify","generation":2,"held":false,"extra":true}),
        json!({"step":"notify","generation":2,"held":false,"checked":"receiver","attempt":null}),
    ] {
        assert!(serde_json::from_value::<ExpectedCancel>(invalid).is_err());
    }
}

#[test]
fn retry_confirmation_decodes_only_named_fields() {
    for object in [
        json!({"step":"notify","generation":2}),
        json!({"step":"notify","generation":2,"code":"caller-changed"}),
    ] {
        let expected: ExpectedRetry = serde_json::from_value(object.clone()).unwrap();
        assert_eq!(serde_json::to_value(expected).unwrap(), object);
    }
    for invalid in [
        json!(["notify", 2]),
        Value::Null,
        json!({"step":"notify"}),
        json!({"generation":2}),
        json!({"step":"notify","generation":2,"code":null}),
        json!({"step":"notify","generation":2,"extra":true}),
    ] {
        assert!(serde_json::from_value::<ExpectedRetry>(invalid).is_err());
    }
}
