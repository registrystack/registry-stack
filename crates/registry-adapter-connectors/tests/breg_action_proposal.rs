// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "breg")]
//! Mock boundary tests for the BReg connector's immediate Action family
//! (N3) and Proposal Action family (N4): prepared evidence, the
//! receipt-horizon refusals, exact-same-key recovery, the observed
//! completion, and the status read, against a scripted in-process BReg.

#[path = "support/mod.rs"]
mod support;

use axum::http::StatusCode;
use registry_adapter_connectors::operation::{
    CommandKey, ConnectorFault, NativeState, Observable, Operation, OutcomeCategory,
    PreparedAttempt,
};
use registry_breg_client::BRegProblemCode;
use serde_json::{json, Value};

use support::{
    action_receipt, problem, proposal, Mock, APPLICATION_ID, PROPOSAL_ID, RECORD_ID, TOKEN,
};

// Current GET replies report whose turn it is. Older receipts can omit it.
fn current_proposal(state: &str, revision: u64, turn: &str) -> support::MockResponse {
    let mut value = proposal(state, revision);
    value["turn"] = json!(turn);
    support::mutation_json(StatusCode::OK, value)
}

fn key(step: &str) -> CommandKey {
    CommandKey::new(format!("adapter-unit/company/{step}")).expect("derived key")
}

#[tokio::test(flavor = "multi_thread")]
async fn the_connector_reports_whether_its_action_needs_target_conditions() {
    let plain = Mock::start("immediate", false).await;
    assert!(!plain.connector.action_requires_target_conditions());
    let guarded = Mock::start_guarded_action().await;
    assert!(guarded.connector.action_requires_target_conditions());
}

#[tokio::test(flavor = "multi_thread")]
async fn immediate_action_catalog_and_prepared_bytes_without_credentials() {
    let mock = Mock::start("immediate", false).await;
    let names: Vec<&str> = mock
        .connector
        .catalog()
        .iter()
        .map(|descriptor| descriptor.name)
        .collect();
    assert!(names.contains(&"breg.action.invoke"));
    assert!(!names.contains(&"breg.proposal.start"));
    let prepared = mock
        .connector
        .action_invoke()
        .prepare(
            &json!({"input": {"legalName": "Action Ltd"}}),
            key("invoke"),
        )
        .expect("prepares");
    assert_eq!(prepared.operation(), "breg.action.invoke");
    let bytes = String::from_utf8_lossy(prepared.as_bytes()).to_string();
    assert!(!bytes.contains(TOKEN));
    assert!(mock.exchanges().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn immediate_action_send_completes_on_the_receipt() {
    let mock = Mock::start("immediate", false).await;
    mock.push(support::mutation_json(StatusCode::OK, action_receipt()));
    let outcome = {
        let prepared = mock
            .connector
            .action_invoke()
            .prepare(
                &json!({"input": {"legalName": "Action Ltd"}}),
                key("invoke"),
            )
            .expect("prepares");
        mock.connector.action_invoke().send(&prepared)
    }
    .expect("send answers");
    assert_eq!(outcome.category, OutcomeCategory::Completed);
    // The correlation names the application identity and its first result
    // record, the surfaces observation reads back.
    assert_eq!(
        outcome.correlation.as_deref(),
        Some(format!("{APPLICATION_ID}/company/{RECORD_ID}").as_str())
    );
    let requests = mock.exchanges();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].uri,
        "/tenant/prefix/v1/actions/register-company?accessProfile=writer"
    );
    assert_eq!(
        requests[0].idempotency_key.as_deref(),
        Some("adapter-unit/company/invoke")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn immediate_action_unknown_outcome_recovers_with_no_duplicate_effect() {
    let mock = Mock::start("immediate", false).await;
    // First attempt: the exchange is sent, then held past the timeout.
    mock.push(support::mutation_json(StatusCode::OK, json!({})).hanging());
    let stored = {
        let prepared = mock
            .connector
            .action_invoke()
            .prepare(
                &json!({"input": {"legalName": "Action Ltd"}}),
                key("invoke"),
            )
            .expect("prepares");
        prepared.as_bytes().to_vec()
    };
    let uncertain = {
        let prepared =
            registry_adapter_connectors::breg::action::PreparedInvoke::from_bytes(&stored)
                .expect("restores");
        mock.connector.action_invoke().send(&prepared)
    }
    .expect("uncertainty is an outcome");
    assert_eq!(uncertain.category, OutcomeCategory::Uncertain);
    // Recovery sends the identical prepared form under the same key; the
    // destination answers the same-command exchange, proving no duplicate
    // key was minted.
    mock.push(support::mutation_json(StatusCode::OK, action_receipt()));
    let recovered = {
        let prepared =
            registry_adapter_connectors::breg::action::PreparedInvoke::from_bytes(&stored)
                .expect("restores");
        mock.connector.action_invoke().recover(&prepared)
    }
    .expect("recovery answers");
    assert_eq!(recovered.category, OutcomeCategory::Completed);
    let requests = mock.requests.lock().unwrap();
    // Every exchange for this command, retries included, carries the same
    // key and byte-identical body: no duplicate key was minted.
    let sent: Vec<(&str, String)> = requests
        .iter()
        .filter(|request| request.method == "POST")
        .map(|request| {
            (request.idempotency_key.as_deref().unwrap_or_default(), {
                let value: Value = serde_json::from_slice(&request.body).expect("body");
                serde_json::to_string(&value).expect("canonical body")
            })
        })
        .collect();
    assert!(
        sent.len() >= 2,
        "the first attempt and its recovery both ran"
    );
    assert!(sent
        .iter()
        .all(|(key, _)| *key == "adapter-unit/company/invoke"));
    assert!(sent.windows(2).all(|pair| pair[0].1 == pair[1].1));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_prepared_action_is_not_sent_under_a_later_register_that_lists_its_own() {
    let mock = Mock::start_at_revision(&format!("sha256:{}", "e".repeat(64))).await;
    let current = mock
        .connector
        .action_invoke()
        .prepare(
            &json!({"input": {"legalName": "Action Ltd"}}),
            key("invoke"),
        )
        .expect("prepares");
    // Only the register revision differs from the command prepared now.
    let mut earlier: Value = serde_json::from_slice(current.as_bytes()).expect("envelope");
    earlier["evidence"]["binding"]["registry_revision"] = json!(support::REVISION);
    let earlier = registry_adapter_connectors::breg::action::PreparedInvoke::from_bytes(
        &serde_json::to_vec(&earlier).expect("envelope bytes"),
    )
    .expect("restores");
    for answer in [
        mock.connector.action_invoke().send(&earlier),
        mock.connector.action_invoke().recover(&earlier),
    ] {
        assert_eq!(answer.unwrap_err(), ConnectorFault::BindingChanged);
    }
    assert!(mock.exchanges().is_empty(), "nothing is sent");
    mock.push(support::mutation_json(StatusCode::OK, action_receipt()));
    let sent = mock.connector.action_invoke().send(&current);
    assert_eq!(sent.expect("sent").category, OutcomeCategory::Completed);
}

#[tokio::test(flavor = "multi_thread")]
async fn immediate_action_observes_the_result_record() {
    let mock = Mock::start("immediate", false).await;
    mock.push({
        let mut body = support::record_body();
        body["data"]["revisionId"] = json!("7");
        support::MockResponse::json(StatusCode::OK, body)
            .with_header("etag", support::SERVER_ETAG)
            .with_header(
                "link",
                "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </tenant/prefix/v1/schemas/company>; rel=\"describedby\"",
            )
    });
    let state: NativeState = mock
        .connector
        .action_invoke()
        .observe(&format!("{APPLICATION_ID}/company/{RECORD_ID}"))
        .expect("observation answers");
    assert_eq!(state.state, "present");
    assert!(state
        .details
        .iter()
        .any(|(name, value)| name == "application" && value == APPLICATION_ID));
}

#[tokio::test(flavor = "multi_thread")]
async fn proposal_families_enable_under_a_proposal_action() {
    let mock = Mock::start("proposal", false).await;
    let names: Vec<&str> = mock
        .connector
        .catalog()
        .iter()
        .map(|descriptor| descriptor.name)
        .collect();
    assert!(names.contains(&"breg.proposal.start"));
    assert!(names.contains(&"breg.proposal.submit"));
    assert!(!names.contains(&"breg.action.invoke"));
}

#[tokio::test(flavor = "multi_thread")]
async fn proposal_start_accepts_with_the_draft_correlation() {
    let mock = Mock::start("proposal", false).await;
    mock.push(support::mutation_json(
        StatusCode::CREATED,
        proposal("draft", 2),
    ));
    let outcome = {
        let prepared = mock
            .connector
            .proposal_start()
            .prepare(
                &json!({"input": {"legalName": "Proposed Ltd"}}),
                key("start"),
            )
            .expect("prepares");
        mock.connector.proposal_start().send(&prepared)
    }
    .expect("send answers");
    assert_eq!(outcome.category, OutcomeCategory::Accepted);
    assert_eq!(outcome.correlation.as_deref(), Some(PROPOSAL_ID));
    let bytes = {
        let prepared = mock
            .connector
            .proposal_start()
            .prepare(
                &json!({"input": {"legalName": "Proposed Ltd"}}),
                key("start"),
            )
            .expect("prepares");
        String::from_utf8_lossy(prepared.as_bytes()).to_string()
    };
    assert!(!bytes.contains(TOKEN));
}

#[tokio::test(flavor = "multi_thread")]
async fn proposal_start_refusal_surfaces_the_product_word() {
    let mock = Mock::start("proposal", false).await;
    mock.push(problem(BRegProblemCode::IdempotencyConflict));
    let outcome = {
        let prepared = mock
            .connector
            .proposal_start()
            .prepare(
                &json!({"input": {"legalName": "Proposed Ltd"}}),
                key("spent"),
            )
            .expect("prepares");
        mock.connector.proposal_start().send(&prepared)
    }
    .expect("refusal is an outcome");
    assert_eq!(outcome.category, OutcomeCategory::Refused);
    assert_eq!(
        outcome.native_problem.as_deref(),
        Some("idempotency.key-reused")
    );
}

/// Send one Proposal start against a scripted answer.
async fn start_answered(answer: support::MockResponse) -> Result<OutcomeCategory, ConnectorFault> {
    let mock = Mock::start("proposal", false).await;
    mock.push(answer);
    let prepared = mock
        .connector
        .proposal_start()
        .prepare(
            &json!({"input": {"legalName": "Proposed Ltd"}}),
            key("deployment"),
        )
        .expect("prepares");
    mock.connector
        .proposal_start()
        .send(&prepared)
        .map(|outcome| outcome.category)
}

/// A refused credential, an unsupported media type, a missing
/// precondition header and a problem word newer than the client answer
/// for the deployment, not for one item: each is a fault, so the pass
/// stops with the position unchanged instead of refusing every item.
#[tokio::test(flavor = "multi_thread")]
async fn deployment_scoped_refusals_are_faults_not_item_refusals() {
    for code in [
        BRegProblemCode::AuthenticationRefused,
        BRegProblemCode::UnsupportedMediaType,
        BRegProblemCode::PreconditionRequired,
    ] {
        assert_eq!(
            start_answered(problem(code)).await,
            Err(ConnectorFault::Native {
                code: Some(code.code().to_owned())
            }),
            "{}",
            code.code()
        );
    }
    // A well-formed problem whose word this client does not know.
    let mut newer = problem(BRegProblemCode::RequestInvalid);
    newer.status = StatusCode::UNPROCESSABLE_ENTITY;
    newer.body = serde_json::to_vec(&json!({
        "type": "https://id.registrystack.org/problems/registry-breg/future/word",
        "title": "Unprocessable Entity",
        "status": 422,
        "detail": "A refusal this client does not know.",
        "code": "future.word",
        "traceId": support::TRACE_ID,
    }))
    .expect("fixture serializes");
    assert_eq!(
        start_answered(newer).await,
        Err(ConnectorFault::Native { code: None }),
        "an unrecognized 4xx problem"
    );
}

/// A refusal of this item's content stays an item refusal.
#[tokio::test(flavor = "multi_thread")]
async fn item_scoped_refusals_stay_refused_outcomes() {
    for code in [
        BRegProblemCode::PreconditionFailed,
        BRegProblemCode::RequestInvalid,
    ] {
        assert_eq!(
            start_answered(problem(code)).await,
            Ok(OutcomeCategory::Refused),
            "{}",
            code.code()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn proposal_submit_completes_at_the_submitted_receipt() {
    let mock = Mock::start("proposal", false).await;
    // The send's fresh authorized read, then the transition.
    mock.push(current_proposal("draft", 2, "party"));
    mock.push(support::mutation_json(
        StatusCode::OK,
        proposal("submitted", 3),
    ));
    let outcome = {
        let prepared = mock
            .connector
            .proposal_submit()
            .prepare(
                &json!({"proposal": PROPOSAL_ID, "submissionVersion": 1, "body": {}}),
                key("submit"),
            )
            .expect("prepares");
        assert!(mock.exchanges().is_empty(), "prepare is I/O free");
        mock.connector.proposal_submit().send(&prepared)
    }
    .expect("send answers");
    assert_eq!(outcome.category, OutcomeCategory::Completed);
    assert_eq!(outcome.correlation.as_deref(), Some(PROPOSAL_ID));
    let requests = mock.exchanges();
    assert_eq!(requests.len(), 2, "one fresh read, one transition");
    assert_eq!(requests[0].method, "GET");
    assert_eq!(requests[1].method, "POST");
    assert_eq!(
        requests[1].idempotency_key.as_deref(),
        Some("adapter-unit/company/submit")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn proposal_submit_horizon_refusals_surface_and_recover_by_reading() {
    // Send answers 409 key-reused: refused, never a fallback.
    let mock = Mock::start("proposal", false).await;
    mock.push(current_proposal("draft", 2, "party"));
    mock.push(problem(BRegProblemCode::IdempotencyConflict));
    let stored = {
        let prepared = mock
            .connector
            .proposal_submit()
            .prepare(
                &json!({"proposal": PROPOSAL_ID, "submissionVersion": 1, "body": {}}),
                key("submit"),
            )
            .expect("prepares");
        prepared.as_bytes().to_vec()
    };
    let refused = {
        let prepared =
            registry_adapter_connectors::breg::proposal::PreparedSubmit::from_bytes(&stored)
                .expect("restores");
        mock.connector.proposal_submit().send(&prepared)
    }
    .expect("refusal is an outcome");
    assert_eq!(refused.category, OutcomeCategory::Refused);
    assert_eq!(
        refused.native_problem.as_deref(),
        Some("idempotency.key-reused")
    );

    // Send answers 410 expired: refused, and recovery reads the resource
    // and returns the observed outcome without sending again.
    let mock = Mock::start("proposal", false).await;
    mock.push(current_proposal("draft", 2, "party"));
    mock.push(problem(BRegProblemCode::IdempotencyExpired));
    let refused = {
        let prepared = mock
            .connector
            .proposal_submit()
            .prepare(
                &json!({"proposal": PROPOSAL_ID, "submissionVersion": 1, "body": {}}),
                key("submit"),
            )
            .expect("prepares");
        mock.connector.proposal_submit().send(&prepared)
    }
    .expect("refusal is an outcome");
    assert_eq!(refused.category, OutcomeCategory::Refused);
    assert_eq!(
        refused.native_problem.as_deref(),
        Some("idempotency.expired")
    );
    // The read shows the transition already holds: observed completion.
    mock.push(current_proposal("submitted", 3, "official"));
    let recovered = {
        let prepared = mock
            .connector
            .proposal_submit()
            .prepare(
                &json!({"proposal": PROPOSAL_ID, "submissionVersion": 1, "body": {}}),
                key("submit"),
            )
            .expect("prepares");
        mock.connector.proposal_submit().recover(&prepared)
    }
    .expect("recovery answers");
    assert_eq!(recovered.category, OutcomeCategory::Completed);
    assert_eq!(recovered.correlation.as_deref(), Some(PROPOSAL_ID));
    let requests = mock.exchanges();
    assert_eq!(
        requests.len(),
        3,
        "read, 410 answer, settle read; no resend"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn proposal_submit_unknown_outcome_recovers_to_the_observed_or_replayed_result() {
    let mock = Mock::start("proposal", false).await;
    // First send: the fresh read answers, then the transition hangs.
    mock.push(current_proposal("draft", 2, "party"));
    mock.push(support::mutation_json(StatusCode::OK, json!({})).hanging());
    let stored = {
        let prepared = mock
            .connector
            .proposal_submit()
            .prepare(
                &json!({"proposal": PROPOSAL_ID, "submissionVersion": 1, "body": {}}),
                key("submit"),
            )
            .expect("prepares");
        prepared.as_bytes().to_vec()
    };
    let uncertain = {
        let prepared =
            registry_adapter_connectors::breg::proposal::PreparedSubmit::from_bytes(&stored)
                .expect("restores");
        mock.connector.proposal_submit().send(&prepared)
    }
    .expect("uncertainty is an outcome");
    assert_eq!(uncertain.category, OutcomeCategory::Uncertain);
    // Recovery: the fresh read proves the draft still holds, so the exact
    // prepared transition is re-armed and executed under the same key.
    mock.push(current_proposal("draft", 2, "party"));
    mock.push(support::mutation_json(
        StatusCode::OK,
        proposal("submitted", 3),
    ));
    let recovered = {
        let prepared =
            registry_adapter_connectors::breg::proposal::PreparedSubmit::from_bytes(&stored)
                .expect("restores");
        mock.connector.proposal_submit().recover(&prepared)
    }
    .expect("recovery answers");
    assert_eq!(recovered.category, OutcomeCategory::Completed);
    let requests = mock.exchanges();
    // Every submit exchange, the lost attempt and its recovery included,
    // carries the one command key.
    let keys: Vec<Option<&str>> = requests
        .iter()
        .filter(|request| request.method == "POST")
        .map(|request| request.idempotency_key.as_deref())
        .collect();
    assert!(
        keys.len() >= 2,
        "the lost attempt and its recovery both ran"
    );
    assert!(keys
        .iter()
        .all(|key| *key == Some("adapter-unit/company/submit")));
}

#[tokio::test(flavor = "multi_thread")]
async fn proposal_submit_refuses_when_the_draft_left_the_transition_behind() {
    let mock = Mock::start("proposal", false).await;
    // The read shows the draft was cancelled: the transition can never
    // run, and no mode falls back.
    mock.push(current_proposal("cancelled", 3, "nobody"));
    let outcome = {
        let prepared = mock
            .connector
            .proposal_submit()
            .prepare(
                &json!({"proposal": PROPOSAL_ID, "submissionVersion": 1, "body": {}}),
                key("submit"),
            )
            .expect("prepares");
        mock.connector.proposal_submit().send(&prepared)
    }
    .expect("refusal is an outcome");
    assert_eq!(outcome.category, OutcomeCategory::Refused);
    assert_eq!(outcome.native_problem.as_deref(), Some("cancelled"));
    assert_eq!(mock.exchanges().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn proposal_status_read_and_observation_agree() {
    let mock = Mock::start("proposal", false).await;
    mock.push(current_proposal("submitted", 3, "official"));
    mock.push(current_proposal("submitted", 3, "official"));
    let summary = mock
        .connector
        .reads()
        .proposal_summary(PROPOSAL_ID)
        .expect("status read answers");
    assert_eq!(summary.id, PROPOSAL_ID);
    assert_eq!(summary.submission_version, 1);
    let state = mock
        .connector
        .proposal_submit()
        .observe(PROPOSAL_ID)
        .expect("observation answers");
    // The same read, value-free: the state word and the lifecycle facts.
    let observed: NativeState = state;
    assert_eq!(observed.state, "submitted");
    assert!(observed
        .details
        .iter()
        .any(|(name, value)| name == "submissionVersion" && value == "1"));
}

/// A spent key answered on recovery of a guarded attempt. The body was
/// rebuilt from a fresh conditions read, so the destination's
/// `idempotency.key-reused` cannot tell the first attempt's own committed
/// effect (which moved the target) from another writer's change: the
/// outcome is uncertain, never a refusal.
fn guarded_recovery_meets_a_spent_key(mock: &Mock) {
    mock.push(support::target_conditions("after-the-first-attempt"));
    mock.push(problem(BRegProblemCode::IdempotencyConflict));
}

fn guarded_input() -> Value {
    json!({"input": {"targetId": RECORD_ID, "legalName": "Guarded Ltd"}})
}

#[tokio::test(flavor = "multi_thread")]
async fn guarded_action_recovery_under_a_spent_key_is_uncertain() {
    let mock = Mock::start_guarded("immediate").await;
    let prepared = mock
        .connector
        .action_invoke()
        .prepare(&guarded_input(), key("invoke"))
        .expect("prepares");
    guarded_recovery_meets_a_spent_key(&mock);
    let recovered = mock
        .connector
        .action_invoke()
        .recover(&prepared)
        .expect("recovery answers");
    assert_eq!(
        recovered.category,
        OutcomeCategory::Uncertain,
        "{recovered:?}"
    );
    assert_eq!(
        recovered.native_problem.as_deref(),
        Some("idempotency.key-reused")
    );
    // The conditions read went first and unkeyed; the one keyed exchange
    // carried the prepared key.
    let exchanges = mock.exchanges();
    assert_eq!(exchanges.len(), 2);
    assert_eq!(exchanges[0].idempotency_key, None);
    assert_eq!(
        exchanges[1].idempotency_key.as_deref(),
        Some("adapter-unit/company/invoke")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn guarded_action_first_send_under_a_spent_key_stays_refused() {
    let mock = Mock::start_guarded("immediate").await;
    let prepared = mock
        .connector
        .action_invoke()
        .prepare(&guarded_input(), key("invoke"))
        .expect("prepares");
    guarded_recovery_meets_a_spent_key(&mock);
    let sent = mock
        .connector
        .action_invoke()
        .send(&prepared)
        .expect("send answers");
    assert_eq!(sent.category, OutcomeCategory::Refused, "{sent:?}");
    assert_eq!(
        sent.native_problem.as_deref(),
        Some("idempotency.key-reused")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unguarded_action_recovery_under_a_spent_key_is_uncertain() {
    // An unguarded recovery resends the saved bytes exactly, yet the
    // destination also answers a byte-identical body with a spent key
    // when the first attempt committed under another package activation,
    // access profile or claims: the first attempt may have committed.
    let mock = Mock::start("immediate", false).await;
    let prepared = mock
        .connector
        .action_invoke()
        .prepare(
            &json!({"input": {"legalName": "Action Ltd"}}),
            key("invoke"),
        )
        .expect("prepares");
    mock.push(problem(BRegProblemCode::IdempotencyConflict));
    let recovered = mock
        .connector
        .action_invoke()
        .recover(&prepared)
        .expect("recovery answers");
    assert_eq!(
        recovered.category,
        OutcomeCategory::Uncertain,
        "{recovered:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn proposal_start_recovery_under_a_spent_key_is_uncertain() {
    let mock = Mock::start("proposal", false).await;
    let prepared = mock
        .connector
        .proposal_start()
        .prepare(
            &json!({"input": {"legalName": "Proposed Ltd"}}),
            key("start"),
        )
        .expect("prepares");
    mock.push(problem(BRegProblemCode::IdempotencyConflict));
    let recovered = mock
        .connector
        .proposal_start()
        .recover(&prepared)
        .expect("recovery answers");
    assert_eq!(
        recovered.category,
        OutcomeCategory::Uncertain,
        "{recovered:?}"
    );
    assert_eq!(
        recovered.native_problem.as_deref(),
        Some("idempotency.key-reused")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn proposal_submit_recovery_past_the_receipt_horizon_is_uncertain() {
    // The read shows the transition does not hold yet, and the keyed
    // exchange answers that the key's receipt expired: whether the first
    // attempt committed is not proven either way.
    let mock = Mock::start("proposal", false).await;
    mock.push(current_proposal("draft", 2, "party"));
    mock.push(problem(BRegProblemCode::IdempotencyExpired));
    let prepared = mock
        .connector
        .proposal_submit()
        .prepare(
            &json!({"proposal": PROPOSAL_ID, "submissionVersion": 1, "body": {}}),
            key("submit"),
        )
        .expect("prepares");
    let recovered = mock
        .connector
        .proposal_submit()
        .recover(&prepared)
        .expect("recovery answers");
    assert_eq!(
        recovered.category,
        OutcomeCategory::Uncertain,
        "{recovered:?}"
    );
    assert_eq!(
        recovered.native_problem.as_deref(),
        Some("idempotency.expired")
    );
}
