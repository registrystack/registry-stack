// SPDX-License-Identifier: Apache-2.0
//! The Casework review producer binding against a mock Casework: submission
//! recovery under one key, cancellation of a request that already ended, the
//! value-free outcome of every refusal, result reads, and the completion
//! sender each connection authenticates.
mod support;

use registry_casework_client::{submission_digest, ReviewCreateRequest};
use registry_coordinator::{
    adapters::{ConnectionConfig, HttpAdapters, RuntimeConfig},
    definition::{CompletionDefinition, CompletionKind, CompletionReference, Definition},
    protocol::{AdapterSet, CallOutcome, CallRequest, CompletionObservation, Operation},
    runtime::ReviewCompletionConfig,
};
use registry_platform_config::SecretReference;
use serde_json::{json, Value};
use wiremock::{
    matchers::{body_json, header, method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

const REQUEST: &str = "00000000-0000-4000-8000-0000000000a1";
const RESULT: &str = "00000000-0000-4000-8000-0000000000a2";
const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PRODUCER: &str = "coordinator";
const PROFILE: &str = "coordinator-producer";
const CANARY: &str = "private-review-canary";

fn create() -> Value {
    json!({
        "policy": {"id":"notice-review","version":"1","digest":format!("sha256:{}","b".repeat(64))},
        "subject": {"source": "applications", "type": "application",
            "id": support::RECORD, "version": "3",
            "digest": format!("sha256:{}", "a".repeat(64))},
        "requesterReference": "application-3",
        "context": {"mode": "submitted", "snapshot": {"summary": CANARY}}
    })
}

fn digest(producer: &str) -> String {
    let request: ReviewCreateRequest = serde_json::from_value(create()).unwrap();
    submission_digest(producer, "applications", &request)
        .unwrap()
        .to_string()
}

fn accepted(submission: &str) -> Value {
    json!({
        "requestId": REQUEST,
        "subject": create()["subject"],
        "policy": {"id": "notice-review", "version": "1",
            "digest": format!("sha256:{}", "b".repeat(64))},
        "submissionDigest": submission,
    })
}

fn result(status: &str) -> Value {
    let accepted = accepted(&digest(PRODUCER));
    let mut value = json!({
        "resultId": RESULT,
        "requestId": REQUEST,
        "subject": accepted["subject"],
        "policy": accepted["policy"],
        "submissionDigest": accepted["submissionDigest"],
        "status": status,
        "completedAt": "2026-10-11T10:00:00Z",
        "availableUntil": "2026-11-11T10:00:00Z",
    });
    // A decided result names the declared outcome it settled with.
    if status == "approved" {
        value["outcome"] = json!("approved");
    }
    value
}

fn json_answer(status: u16, body: Value) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("traceparent", support::TRACE)
        .set_body_raw(body.to_string(), "application/json")
}

fn problem(status: u16, code: &str, title: &str, detail: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("traceparent", support::TRACE)
        .set_body_raw(
            json!({
                "type": format!(
                    "https://id.registrystack.org/problems/registry-casework/{}",
                    code.replace('.', "/")
                ),
                "title": title,
                "status": status,
                "detail": detail,
                "code": code,
                "traceId": TRACE_ID,
            })
            .to_string(),
            "application/problem+json",
        )
}

/// The outcome's kind and code; a success shows no value.
fn describe(outcome: &CallOutcome) -> String {
    match outcome {
        CallOutcome::Success(_) => "success".into(),
        CallOutcome::Retryable { code, .. } => format!("retryable {code}"),
        CallOutcome::UncertainRetryable { code, .. } => format!("uncertain-retryable {code}"),
        CallOutcome::Refused { code } => format!("refused {code}"),
        CallOutcome::DeclaredRefusal(_) => "declared-refusal".into(),
        CallOutcome::Uncertain { code } => format!("uncertain {code}"),
        CallOutcome::ReceiptExpired => "receipt-expired".into(),
        CallOutcome::SubmitFailed(_) => "submit-failed".into(),
        CallOutcome::InForceAmbiguous(_) => "in-force-ambiguous".into(),
    }
}

fn submit(key: &str) -> CallRequest {
    CallRequest {
        operation_contract: None,
        connection: "review".into(),
        operation: Operation::SubmitReviewRequest,
        input: create(),
        idempotency_key: Some(key.into()),
    }
}

fn cancel(key: &str) -> CallRequest {
    CallRequest {
        operation_contract: None,
        connection: "review".into(),
        operation: Operation::CancelReviewRequest,
        input: json!({"request": accepted(&digest(PRODUCER)), "reason": "review-timed-out"}),
        idempotency_key: Some(key.into()),
    }
}

struct Fixture {
    adapters: HttpAdapters,
    token: MockServer,
    casework: MockServer,
    _root: tempfile::TempDir,
}

async fn fixture() -> Fixture {
    let token = MockServer::start().await;
    let casework = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let issuer = support::issuer().await;
    let mut config = support::config(root.path(), &issuer, &casework.uri(), &casework.uri());
    let mut authorization = config.connections["applications"]
        .authorization()
        .unwrap()
        .clone();
    authorization.token_endpoint = format!("{}/token", token.uri()).parse().unwrap();
    authorization.resource = "urn:example:casework".into();
    authorization.scopes = vec!["casework:review".into()];
    config.connections.insert(
        "review".into(),
        ConnectionConfig::CaseworkReviewProducer(
            registry_coordinator::runtime::CaseworkConnectionConfig {
                maximum_concurrent_calls: None,
                base_url: casework.uri().parse().unwrap(),
                authorization,
                profile: PROFILE.into(),
                producer: PRODUCER.into(),
                completion: None,
                result_check_seconds: None,
                request_link: None,
            },
        ),
    );
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "fixture-token", "token_type": "Bearer", "expires_in": 40,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"})))
        .mount(&token)
        .await;
    let adapters = HttpAdapters::new(&config).unwrap();
    issuer.stop().await;
    Fixture {
        adapters,
        token,
        casework,
        _root: root,
    }
}

#[tokio::test]
async fn submit_review_request_recovers_the_accepted_request_under_the_same_key() {
    let fixture = fixture().await;
    Mock::given(method("POST"))
        .and(path("/v1/review-requests"))
        .and(query_param("accessProfile", PROFILE))
        .and(header("authorization", "Bearer fixture-token"))
        .and(header("idempotency-key", "review-key"))
        .and(body_json(create()))
        .respond_with(json_answer(200, accepted(&digest(PRODUCER))))
        .expect(2)
        .mount(&fixture.casework)
        .await;
    let first = fixture.adapters.call(&submit("review-key")).await;
    let recovered = fixture.adapters.call(&submit("review-key")).await;
    let CallOutcome::Success(first) = first else {
        panic!("the accepted review request is the step output");
    };
    let CallOutcome::Success(recovered) = recovered else {
        panic!("the same key recovers the accepted review request");
    };
    assert_eq!(first, accepted(&digest(PRODUCER)));
    assert_eq!(recovered, first);
    registry_coordinator::contracts::contract(Operation::SubmitReviewRequest)
        .check_output(&first)
        .unwrap();
    registry_coordinator::contracts::contract(Operation::SubmitReviewRequest)
        .check_input(&create())
        .unwrap();
}

#[tokio::test]
async fn submit_review_request_holds_an_acceptance_bound_to_another_producer() {
    let fixture = fixture().await;
    Mock::given(method("POST"))
        .and(path("/v1/review-requests"))
        .respond_with(json_answer(200, accepted(&digest("another-producer"))))
        .expect(1)
        .mount(&fixture.casework)
        .await;
    let outcome = fixture.adapters.call(&submit("review-key")).await;
    assert!(
        matches!(&outcome, CallOutcome::Uncertain { code } if code == "invalid-response"),
        "{}",
        describe(&outcome)
    );
}

#[tokio::test]
async fn accepted_policy_must_match_the_exact_requested_revision() {
    for (field, value) in [
        ("id", json!("other-policy")),
        ("version", json!("2")),
        ("digest", json!(format!("sha256:{}", "d".repeat(64)))),
    ] {
        let fixture = fixture().await;
        let mut response = accepted(&digest(PRODUCER));
        response["policy"][field] = value;
        Mock::given(method("POST"))
            .and(path("/v1/review-requests"))
            .respond_with(json_answer(201, response))
            .expect(1)
            .mount(&fixture.casework)
            .await;
        assert!(
            matches!(fixture.adapters.call(&submit("exact-policy")).await,CallOutcome::Uncertain {code} if code=="invalid-response")
        );
    }
}

#[tokio::test]
async fn cancel_review_request_counts_a_request_that_already_ended_as_done() {
    let fixture = fixture().await;
    for (outcome, status) in [("cancelled", "cancelled"), ("already-terminal", "approved")] {
        fixture.casework.reset().await;
        let answer = json!({"outcome": outcome, "result": result(status)});
        Mock::given(method("POST"))
            .and(path(format!("/v1/review-requests/{REQUEST}/cancel")))
            .and(query_param("accessProfile", PROFILE))
            .and(header("authorization", "Bearer fixture-token"))
            .and(header("idempotency-key", "cancel-key"))
            .and(body_json(
                json!({"subject": create()["subject"], "reason": "review-timed-out"}),
            ))
            .respond_with(json_answer(200, answer.clone()))
            .expect(1)
            .mount(&fixture.casework)
            .await;
        let CallOutcome::Success(value) = fixture.adapters.call(&cancel("cancel-key")).await else {
            panic!("a {outcome} answer completes the cancel step");
        };
        assert_eq!(value, answer);
        let contract = registry_coordinator::contracts::contract(Operation::CancelReviewRequest);
        contract.check_output(&value).unwrap();
        contract.check_input(&cancel("cancel-key").input).unwrap();
    }
}

#[tokio::test]
async fn review_refusals_are_value_free_and_ambiguous_submissions_are_held() {
    let cases: Vec<(ResponseTemplate, &str, &str)> = vec![
        (
            problem(
                410,
                "idempotency.expired",
                "Idempotency window expired",
                "The stored response for this idempotency key has expired. Reconcile the original operation before choosing a new key.",
            ),
            "receipt-expired",
            "",
        ),
        (
            problem(
                401,
                "authentication.refused",
                "Authentication refused",
                "The bearer credential is missing, invalid, or expired. Sign in again.",
            ),
            "refused",
            "product-forbidden",
        ),
        (
            problem(
                409,
                "review.submission-conflict",
                "Review submission conflict",
                "The same producer, source subject, version, and policy were already submitted with different canonical content.",
            ),
            "refused",
            "product-refused",
        ),
        (
            problem(429, "edge.rate-limited", "Slow down", CANARY),
            "retryable",
            "rate-limited",
        ),
        (
            problem(503, "edge.unavailable", "Unavailable", CANARY),
            "uncertain",
            "transport-uncertain",
        ),
        (
            ResponseTemplate::new(502).set_body_raw(CANARY, "text/html"),
            "uncertain",
            "transport-uncertain",
        ),
        (
            ResponseTemplate::new(200)
                .insert_header("traceparent", support::TRACE)
                .set_body_raw(CANARY, "application/json"),
            "uncertain",
            "invalid-response",
        ),
    ];
    for (answer, kind, code) in cases {
        let fixture = fixture().await;
        Mock::given(method("POST"))
            .and(path("/v1/review-requests"))
            .respond_with(answer)
            .expect(1)
            .mount(&fixture.casework)
            .await;
        let outcome = fixture.adapters.call(&submit("review-key")).await;
        assert!(!describe(&outcome).contains(CANARY));
        match (kind, &outcome) {
            ("receipt-expired", CallOutcome::ReceiptExpired) => {}
            ("refused", CallOutcome::Refused { code: observed })
            | ("retryable", CallOutcome::Retryable { code: observed, .. })
            | ("uncertain", CallOutcome::Uncertain { code: observed })
                if observed == code => {}
            _ => panic!("expected {kind} {code}, observed {}", describe(&outcome)),
        }
    }
}

/// A question that the procedure's owner wrote names its piece of work.
fn own_question() -> CallRequest {
    let mut request = submit("review-key");
    request.input["policy"] = json!({"id":"public-places-answer"});
    request.input["work"] = json!({"procedure":"small-event","step":"work-2","round":1});
    request
}

fn refused_for(answer: ResponseTemplate, path: &str, reason: &str) -> ResponseTemplate {
    answer
        .insert_header("registry-review-validation-path", path)
        .insert_header("registry-review-validation-reason", reason)
}

fn refused_at(answer: ResponseTemplate, path: &str) -> ResponseTemplate {
    refused_for(answer, path, "schema-mismatch")
}

#[tokio::test]
async fn a_refused_question_of_the_owner_names_what_a_person_has_to_put_right() {
    let unprocessable = || {
        problem(
            422,
            "request.unprocessable",
            "Request could not be processed",
            "The request body does not match the Casework contract.",
        )
    };
    let invalid = || {
        problem(
            400,
            "request.invalid",
            "Invalid request",
            "The request is invalid.",
        )
    };
    let forbidden = || {
        problem(
            403,
            "operation.not-authorized",
            "Operation not authorized",
            CANARY,
        )
    };
    let conflict = || {
        problem(
            409,
            "review.submission-conflict",
            "Review submission conflict",
            CANARY,
        )
    };
    let expired = || {
        problem(
            410,
            "review.result-expired",
            "Review result expired",
            CANARY,
        )
    };
    let mismatch = || {
        problem(
            409,
            "review.policy-mismatch",
            "Review policy mismatch",
            CANARY,
        )
    };
    let cases = [
        (
            refused_at(unprocessable(), "$.work"),
            "casework-too-old",
            None,
        ),
        // Only exactly this member and reason say that Casework is too old. Any
        // other member it cannot read means that the versions differ, for every
        // request. The case waits for an upgrade and never ends for it.
        (
            refused_for(unprocessable(), "$.work", "text-invalid"),
            "casework-contract-differs",
            Some("casework-contract-differs"),
        ),
        (
            refused_at(unprocessable(), "$.work.round"),
            "casework-contract-differs",
            None,
        ),
        (
            refused_at(unprocessable(), "$.policy"),
            "casework-contract-differs",
            Some("casework-contract-differs"),
        ),
        (
            refused_at(unprocessable(), "$.context.reference"),
            "casework-contract-differs",
            Some("casework-contract-differs"),
        ),
        (
            unprocessable(),
            "casework-contract-differs",
            Some("casework-contract-differs"),
        ),
        (
            refused_at(invalid(), "$.resultConstraints.result"),
            "office-policy-changed",
            Some("product-refused"),
        ),
        (
            forbidden(),
            "office-policy-changed",
            Some("product-forbidden"),
        ),
        (conflict(), "question-changed", Some("product-refused")),
        (expired(), "review-result-expired", Some("product-refused")),
        // A decision names one exact version of its policy, so a person has to
        // choose between that version and a procedure that names another one.
        (
            mismatch(),
            "office-policy-changed",
            Some("review-policy-differs"),
        ),
    ];
    for (answer, own, other) in cases {
        for (request, expected) in [
            (own_question(), Some(own)),
            // A request without `work` keeps its outcome, except for a 422
            // and a policy that differs from the one it names.
            (submit("review-key"), other),
        ] {
            let Some(expected) = expected else { continue };
            let fixture = fixture().await;
            Mock::given(method("POST"))
                .and(path("/v1/review-requests"))
                .respond_with(answer.clone())
                .expect(1)
                .mount(&fixture.casework)
                .await;
            let outcome = fixture.adapters.call(&request).await;
            assert_eq!(describe(&outcome), format!("refused {expected}"));
        }
    }
}

#[tokio::test]
async fn only_an_unclear_reply_to_a_withdrawal_may_be_sent_again() {
    let mut other_request = result("approved");
    other_request["requestId"] = json!("00000000-0000-4000-8000-0000000000ff");
    let mut other_subject = result("approved");
    other_subject["subject"]["version"] = json!("4");
    let cases: Vec<(ResponseTemplate, &str)> = vec![
        (
            problem(503, "edge.unavailable", "Unavailable", CANARY),
            "uncertain-retryable transport-uncertain",
        ),
        (
            ResponseTemplate::new(502).set_body_raw(CANARY, "text/html"),
            "uncertain-retryable transport-uncertain",
        ),
        (
            problem(
                410,
                "review.result-expired",
                "Review result expired",
                "The retained review result is no longer available. Reconcile through the producer's retained source correlation.",
            ),
            "refused review-result-expired",
        ),
        (
            json_answer(
                200,
                json!({"outcome":"already-terminal","result":other_request}),
            ),
            "uncertain invalid-response",
        ),
        (
            json_answer(
                200,
                json!({"outcome":"already-terminal","result":other_subject}),
            ),
            "uncertain invalid-response",
        ),
    ];
    for (answer, expected) in cases {
        let fixture = fixture().await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/review-requests/{REQUEST}/cancel")))
            .respond_with(answer)
            .expect(1)
            .mount(&fixture.casework)
            .await;
        let outcome = fixture.adapters.call(&cancel("cancel-key")).await;
        assert_eq!(describe(&outcome), expected);
    }
}

#[tokio::test]
async fn a_cancellation_that_casework_cannot_read_waits_for_an_upgrade() {
    let fixture = fixture().await;
    let answer = problem(
        422,
        "request.unprocessable",
        "Request could not be processed",
        "The request body does not match the Casework contract.",
    );
    Mock::given(method("POST"))
        .and(path(format!("/v1/review-requests/{REQUEST}/cancel")))
        .respond_with(refused_at(answer, "$.reason"))
        .expect(1)
        .mount(&fixture.casework)
        .await;
    let outcome = fixture.adapters.call(&cancel("cancel-key")).await;
    assert_eq!(describe(&outcome), "refused casework-contract-differs");
}

#[tokio::test]
async fn invalid_review_commands_never_reach_casework() {
    let fixture = fixture().await;
    let mut unknown_member = submit("review-key");
    unknown_member.input["extra"] = json!(CANARY);
    let mut without_key = submit("review-key");
    without_key.idempotency_key = None;
    let mut spaced_key = submit("review-key");
    spaced_key.idempotency_key = Some("spaced key".into());
    let mut missing_reason = cancel("cancel-key");
    missing_reason
        .input
        .as_object_mut()
        .unwrap()
        .remove("reason");
    let mut retired_context = submit("review-key");
    retired_context.input["context"] =
        json!({"strategy":"submitted","snapshot":{"summary":CANARY}});
    let mut unbound_context = submit("review-key");
    unbound_context.input["context"] = json!({"mode":"current-source","reference":"application-3"});
    let mut wrong_connection = submit("review-key");
    wrong_connection.connection = "notices".into();
    let mut wrong_operation = submit("review-key");
    wrong_operation.operation = Operation::SubmitMessage;
    for (request, code) in [
        (unknown_member, "invalid-command"),
        (without_key, "invalid-command"),
        (spaced_key, "invalid-command"),
        (missing_reason, "invalid-command"),
        (retired_context, "invalid-command"),
        (unbound_context, "invalid-command"),
        (wrong_connection, "operation-unbound"),
        (wrong_operation, "operation-unbound"),
    ] {
        let outcome = fixture.adapters.call(&request).await;
        assert!(
            matches!(&outcome, CallOutcome::Refused { code: observed } if observed == code),
            "{}",
            describe(&outcome)
        );
    }
    assert!(fixture
        .casework
        .received_requests()
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn a_refused_producer_credential_sends_nothing_to_casework() {
    let fixture = fixture().await;
    fixture.token.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&fixture.token)
        .await;
    let outcome = fixture.adapters.call(&submit("review-key")).await;
    assert!(
        matches!(&outcome, CallOutcome::Refused { code } if code == "credential-refused"),
        "{}",
        describe(&outcome)
    );
    assert!(fixture
        .casework
        .received_requests()
        .await
        .unwrap()
        .is_empty());
}

/// A result read's kind and code; a settled read shows no value.
fn describe_read(read: &CompletionObservation) -> String {
    match read {
        CompletionObservation::Settled(_) => "settled".into(),
        CompletionObservation::Pending { .. } => "pending".into(),
        CompletionObservation::Retryable { code, .. } => format!("retryable {code}"),
        CompletionObservation::Hold { code } => format!("hold {code}"),
        CompletionObservation::Followed { .. } => "followed".into(),
    }
}

fn empty(status: u16) -> ResponseTemplate {
    ResponseTemplate::new(status).insert_header("traceparent", support::TRACE)
}

#[tokio::test]
async fn a_result_read_names_each_casework_answer_without_a_value() {
    let mut substituted = result("approved");
    substituted["subject"]["version"] = json!("4");
    let cases: Vec<(ResponseTemplate, &str)> = vec![
        (json_answer(200, result("approved")), "settled"),
        (empty(202), "pending"),
        (empty(404), "hold review-request-unknown"),
        (empty(410), "hold review-result-expired"),
        (json_answer(200, substituted), "hold invalid-response"),
        (
            problem(429, "edge.rate-limited", "Slow down", CANARY),
            "retryable rate-limited",
        ),
        (
            problem(
                401,
                "authentication.refused",
                "Authentication refused",
                "The bearer credential is missing, invalid, or expired. Sign in again.",
            ),
            "hold product-forbidden",
        ),
        (
            problem(503, "edge.unavailable", "Unavailable", CANARY),
            "retryable transport-unavailable",
        ),
        (
            ResponseTemplate::new(200)
                .insert_header("traceparent", support::TRACE)
                .set_body_raw(CANARY, "application/json"),
            "hold invalid-response",
        ),
        // An intermediary's own page is outside Casework's catalogue, but its
        // status still says the read may be repeated.
        (
            empty(408).set_body_raw(CANARY, "text/html"),
            "retryable transport-unavailable",
        ),
        (
            empty(429).set_body_raw(CANARY, "text/html"),
            "retryable rate-limited",
        ),
        (
            empty(502).set_body_raw(CANARY, "text/html"),
            "retryable transport-unavailable",
        ),
    ];
    let definition = Definition::load(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/review-wait"),
    )
    .unwrap();
    let contract = definition
        .completion_contract(&CompletionReference {
            step: "submit-review".into(),
            name: "result".into(),
        })
        .unwrap();
    for (answer, expected) in cases {
        let fixture = fixture().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/review-requests/{REQUEST}/result")))
            .and(query_param("accessProfile", PROFILE))
            .and(header("authorization", "Bearer fixture-token"))
            .respond_with(answer)
            .expect(1)
            .mount(&fixture.casework)
            .await;
        let read = fixture
            .adapters
            .observe_completion(
                &review_read("review"),
                &accepted(&digest(PRODUCER)),
                &completion(),
            )
            .await;
        let observed = describe_read(&read);
        assert!(!observed.contains(CANARY));
        assert_eq!(observed, expected);
        if let CompletionObservation::Settled(value) = read {
            assert_eq!(value, result("approved"));
            contract.check(&value).unwrap();
        }
    }
}

#[tokio::test]
async fn a_result_read_without_an_accepted_request_or_casework_binding_sends_nothing() {
    let fixture = fixture().await;
    let mut unknown_member = accepted(&digest(PRODUCER));
    unknown_member["extra"] = json!(CANARY);
    for (connection, value, expected) in [
        ("review", unknown_member, "hold invalid-command"),
        ("review", json!(CANARY), "hold invalid-command"),
        (
            "notices",
            accepted(&digest(PRODUCER)),
            "hold operation-unbound",
        ),
        (
            "absent",
            accepted(&digest(PRODUCER)),
            "hold operation-unbound",
        ),
    ] {
        let read = fixture
            .adapters
            .observe_completion(&review_read(connection), &value, &completion())
            .await;
        assert_eq!(describe_read(&read), expected);
    }
    assert!(fixture
        .casework
        .received_requests()
        .await
        .unwrap()
        .is_empty());
}

fn with_completion(config: &mut RuntimeConfig, root: &std::path::Path, name: &str, key: &[u8]) {
    let file = format!("{name}-completion-key");
    support::private_file(&root.join(&file), key);
    let mut connection = config.connections["review"].clone();
    let ConnectionConfig::CaseworkReviewProducer(ref mut binding) = connection else {
        panic!("Casework binding")
    };
    binding.result_check_seconds = None;
    binding.completion = Some(ReviewCompletionConfig {
        recipient_binding: format!("{name}-v1"),
        hmac_sha256_key_ref: SecretReference::parse(format!("secret:file/{file}")).unwrap(),
        previous_hmac_sha256_key_ref: None,
    });
    config.connections.insert(name.into(), connection);
}

async fn completion_fixture() -> (HttpAdapters, tempfile::TempDir) {
    let root = tempfile::tempdir().unwrap();
    let issuer = support::issuer().await;
    let mut config = support::config(
        root.path(),
        &issuer,
        "http://127.0.0.1:9",
        "http://127.0.0.1:9",
    );
    config.connections.insert(
        "review".into(),
        ConnectionConfig::CaseworkReviewProducer(
            registry_coordinator::runtime::CaseworkConnectionConfig {
                maximum_concurrent_calls: None,
                base_url: "http://127.0.0.1:9".parse().unwrap(),
                authorization: config.connections["applications"]
                    .authorization()
                    .unwrap()
                    .clone(),
                profile: PROFILE.into(),
                producer: PRODUCER.into(),
                completion: None,
                result_check_seconds: Some(registry_platform_yaml::BoundedU32::new(120).unwrap()),
                request_link: None,
            },
        ),
    );
    with_completion(&mut config, root.path(), "intake", &[0x10; 32]);
    with_completion(&mut config, root.path(), "appeals", &[0x20; 32]);
    let adapters = HttpAdapters::new(&config).unwrap();
    issuer.stop().await;
    (adapters, root)
}

#[tokio::test]
async fn a_completion_verifies_only_under_its_own_bindings_key() {
    use registry_platform_crypto::delivery_signature::{
        self, DeliveryKey, DeliveryKeys, SignedContent,
    };
    let (adapters, _root) = completion_fixture().await;
    let sender = DeliveryKeys::new(DeliveryKey::new(&[0x10; 32]).unwrap(), None).unwrap();
    let signature = delivery_signature::sign(&sender, "event-id", 1_800_000_000, b"{}").unwrap();
    let content = SignedContent {
        id: "event-id",
        timestamp: "1800000000",
        signature: &signature,
        body: b"{}",
    };
    let (intake, intake_keys) = adapters.review_completion("intake-v1").unwrap();
    assert_eq!(intake, "intake");
    assert!(delivery_signature::verify_authenticity(intake_keys, content).is_ok());
    let (appeals, appeals_keys) = adapters.review_completion("appeals-v1").unwrap();
    assert_eq!(appeals, "appeals");
    assert!(delivery_signature::verify_authenticity(appeals_keys, content).is_err());
    assert!(adapters.review_completion("review-v1").is_none());
    assert!(adapters.review_completion("intake-v2").is_none());
    assert_eq!(adapters.observation_interval("review", &completion()), 120);
    assert_eq!(
        adapters.observation_interval("intake", &completion()),
        registry_coordinator::runtime::DEFAULT_RESULT_CHECK_SECONDS
    );
}

fn completion() -> CompletionDefinition {
    CompletionDefinition {
        kind: CompletionKind::CaseworkResult {},
        output: registry_coordinator::contracts::casework_completion_schema().clone(),
        revision: format!("sha256:{}", "0".repeat(64)),
    }
}
fn review_read(connection: &str) -> CallRequest {
    CallRequest {
        connection: connection.into(),
        operation: Operation::SubmitReviewRequest,
        input: create(),
        idempotency_key: None,
        operation_contract: None,
    }
}
