// SPDX-License-Identifier: Apache-2.0
//! Proposals of one pinned BReg Proposal Action: the calls that read, start,
//! submit and cancel one, and the follow that turns a current Proposal Get
//! into a wait observation.
//!
//! A run never approves, rejects or applies a Proposal; BReg and its review
//! authority decide. The follow settles only from the current Proposal Get
//! under the connection profile's own get grant, never from an event.

use registry_breg_client::{
    BRegActionBinding, BRegActionInvocationRequest, BRegIdempotencyKey, BRegPreparedProposal,
    BRegProblemCode, BRegProposal, BRegProposalApplicationReason, BRegProposalApplicationState,
    BRegProposalState, BRegProposalTurn, BaseRegistryClient, BaseRegistryClientError,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::{
    adapters::{product_call, refused},
    breg_action::{data_client, failure, ActionContract},
    definition::{CallAs, MANDATE_NOT_HELD},
    protocol::{
        CallOutcome, CallRequest, CompletionObservation, Operation, ProposalObservation, ReadyCall,
        SubmitFailure,
    },
};

/// Hold code for a submitted Proposal blocked by a BReg package activation.
pub(crate) const PROPOSAL_PACKAGE_CHANGED: &str = "proposal-package-changed";
/// Hold code for a submitted Proposal whose BReg application is blocked.
pub(crate) const PROPOSAL_APPLICATION_BLOCKED: &str = "proposal-application-blocked";

/// Maps an allowlisted blocked-Proposal hold code back to its static constant.
pub(crate) fn blocked_hold_code(code: &str) -> Option<&'static str> {
    match code {
        PROPOSAL_PACKAGE_CHANGED => Some(PROPOSAL_PACKAGE_CHANGED),
        PROPOSAL_APPLICATION_BLOCKED => Some(PROPOSAL_APPLICATION_BLOCKED),
        _ => None,
    }
}

/// Classifies the two BReg block signals on a `submitted` Proposal: any
/// `blockedReason`, known here or not, and `applicationStatus.state: blocked`.
/// A block is nobody's decision, so it must never settle a wait. Active
/// `pending` or `applying` automatic retries are not blocked even when
/// carrying a retry reason. The code is one of two constants, never the text
/// BReg served.
fn blocked_submission_hold_code(proposal: &BRegProposal) -> Option<&'static str> {
    if proposal.state() != BRegProposalState::Submitted {
        return None;
    }
    if let Some(reason) = proposal.blocked_reason() {
        return Some(if reason == "package-changed" {
            PROPOSAL_PACKAGE_CHANGED
        } else {
            PROPOSAL_APPLICATION_BLOCKED
        });
    }
    let status = proposal.application_status()?;
    if status.state != BRegProposalApplicationState::Blocked {
        return None;
    }
    if status.reason == Some(BRegProposalApplicationReason::PackageChanged) {
        Some(PROPOSAL_PACKAGE_CHANGED)
    } else {
        Some(PROPOSAL_APPLICATION_BLOCKED)
    }
}

/// The input of `breg.read-proposal/v1` and `breg.cancel-proposal/v1`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct ProposalReference {
    proposal_id: Uuid,
}

/// The output of every Proposal call: which Proposal the run holds, of which
/// Action revision, at which submission version and state.
#[derive(Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct ProposalReceipt {
    proposal_id: Uuid,
    action_id: String,
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^sha256:[0-9a-f]{64}$"))
    )]
    action_revision: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    submission_version: u32,
    state: BRegProposalState,
}

/// The part of an accepted call output the follow binds to.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Accepted {
    proposal_id: Uuid,
    submission_version: u32,
}

fn receipt(proposal: &BRegProposal) -> CallOutcome {
    let Ok(proposal_id) = Uuid::parse_str(proposal.id()) else {
        return CallOutcome::Uncertain {
            code: "invalid-response".into(),
        };
    };
    match serde_json::to_value(ProposalReceipt {
        proposal_id,
        action_id: proposal.action_id().to_owned(),
        action_revision: proposal.action_revision().to_owned(),
        submission_version: proposal.submission_version(),
        state: proposal.state(),
    }) {
        Ok(value) => CallOutcome::Success(value),
        Err(_) => CallOutcome::Uncertain {
            code: "invalid-response".into(),
        },
    }
}

/// The outcomes a follow of `operation` can return. A run that submitted
/// the Proposal sees a return to its holder as `returned`; a run that
/// started or read one keeps waiting while the holder revises.
pub(crate) fn outcomes(operation: Operation) -> &'static [&'static str] {
    if operation == Operation::SubmitProposal {
        &["applied", "rejected", "cancelled", "returned"]
    } else {
        &["applied", "rejected", "cancelled"]
    }
}

/// The settled `input`: the Action's input members, none required, because
/// BReg discloses only the members the connection profile may read.
pub(crate) fn settled_input(action_input: &Value) -> Value {
    let mut input = action_input
        .pointer("/properties/input")
        .filter(|schema| schema.is_object())
        .cloned()
        .unwrap_or_else(|| json!({"type": "object"}));
    if let Some(schema) = input.as_object_mut() {
        schema.remove("required");
    }
    input
}

/// The output a `wait-for` on the host-owned `proposal` completion holds.
pub(crate) fn completion_schema(operation: Operation, input: Value) -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": format!("{} proposal completion", operation.as_str()),
        "type": "object",
        "additionalProperties": false,
        "required": ["outcome", "proposalId", "submissionVersion", "actionRevision", "input"],
        "properties": {
            "outcome": {"type": "string", "enum": outcomes(operation)},
            "proposalId": {"type": "string", "format": "uuid"},
            "submissionVersion": {"type": "integer", "minimum": 1},
            "actionRevision": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            "decision": {
                "type": "object",
                "additionalProperties": false,
                "required": ["status", "decidedAt"],
                "properties": {
                    "status": {"type": "string",
                        "enum": ["approved", "rejected", "changes-requested", "answered"]},
                    "decidedAt": {"type": "string", "format": "date-time"},
                    "publicReason": {"type": "string"}
                }
            },
            "input": input
        }
    })
}

/// Whether a stored completion is the host-owned one for this operation.
pub(crate) fn completion_matches(operation: Operation, output: &Value) -> bool {
    operation.follows_proposal()
        && output
            .pointer("/properties/input")
            .filter(|input| input.get("type").and_then(Value::as_str) == Some("object"))
            .is_some_and(|input| *output == completion_schema(operation, input.clone()))
}

fn pinned(request: &CallRequest) -> Result<&ActionContract, CallOutcome> {
    request
        .operation_contract
        .as_ref()
        .ok_or_else(|| refused("action-contract-missing"))
}

/// Reads one Proposal through the profile's own get grant. A Proposal of
/// another Action is not the one this operation names.
async fn current(
    client: &BaseRegistryClient,
    profile: &str,
    expected: &ActionContract,
    proposal_id: Uuid,
) -> Result<BRegProposal, Reading> {
    let metadata = crate::adapters::breg_metadata_client(client)
        .map_err(Reading::Failed)?
        .registry_contract(Some(profile))
        .await
        .map_err(|error| match error.status() {
            // Metadata is always read under the service profile.
            Some(403) => Reading::Ungranted,
            _ => Reading::Failed(error),
        })?;
    let binding = metadata
        .value
        .select_proposal_get(profile)
        .map_err(|_| Reading::Ungranted)?;
    let proposal = client
        .get_proposal(&binding, &proposal_id.to_string())
        .await
        .map_err(Reading::Failed)?
        .value;
    if proposal.action_id() != expected.action_id {
        return Err(Reading::OtherAction);
    }
    Ok(proposal)
}

enum Reading {
    Failed(BaseRegistryClientError),
    Ungranted,
    OtherAction,
}

impl Reading {
    fn call_outcome(self, call_as: CallAs) -> CallOutcome {
        match self {
            Self::Failed(error) => failure(error, false, call_as),
            Self::Ungranted => refused("product-forbidden"),
            Self::OtherAction => refused("invalid-command"),
        }
    }

    fn wait_outcome(self, call_as: CallAs) -> CompletionObservation {
        match self {
            Self::Ungranted => unreadable(),
            Self::OtherAction => CompletionObservation::Hold {
                code: "completion-invalid-response".into(),
            },
            Self::Failed(error) => match (call_as, error.status(), error.problem_code()) {
                (CallAs::Party, Some(403), Some(BRegProblemCode::ActingForNotHeld)) => {
                    CompletionObservation::Hold {
                        code: MANDATE_NOT_HELD.into(),
                    }
                }
                (_, Some(401 | 403 | 404), _) => unreadable(),
                _ => CompletionObservation::from_failure(failure(error, false, CallAs::Service)),
            },
        }
    }
}

fn reference(request: &CallRequest) -> Result<Uuid, CallOutcome> {
    serde_json::from_value::<ProposalReference>(request.input.clone())
        .map(|reference| reference.proposal_id)
        .map_err(|_| refused("invalid-command"))
}

fn key(request: &CallRequest) -> Result<BRegIdempotencyKey, CallOutcome> {
    request
        .idempotency_key
        .as_deref()
        .and_then(|key| BRegIdempotencyKey::parse(key).ok())
        .ok_or_else(|| refused("invalid-command"))
}

/// `breg.read-proposal/v1`: the Proposal a person started, by id.
pub(crate) async fn read(
    client: &BaseRegistryClient,
    profile: &str,
    request: &CallRequest,
    call_as: CallAs,
) -> CallOutcome {
    let (id, expected) = match reference(request).and_then(|id| Ok((id, pinned(request)?))) {
        Ok(found) => found,
        Err(outcome) => return outcome,
    };
    match current(client, profile, expected, id).await {
        Ok(proposal) => {
            if let Some(code) = blocked_submission_hold_code(&proposal) {
                return refused(code);
            }
            receipt(&proposal)
        }
        Err(reading) => reading.call_outcome(call_as),
    }
}

/// A Proposal operation's own refusal is not a declared business refusal.
fn mutation_failure(error: BaseRegistryClientError, call_as: CallAs) -> CallOutcome {
    // The typed 403 is distinct from a 422 Action refusal with the same label.
    let mandate = error.problem_code() == Some(BRegProblemCode::ActingForNotHeld);
    match failure(error, true, call_as) {
        CallOutcome::DeclaredRefusal(_) if !mandate => refused("product-refused"),
        outcome => outcome,
    }
}

fn submit_failure(error: BaseRegistryClientError, call_as: CallAs) -> CallOutcome {
    let failure = match mutation_failure(error, call_as) {
        CallOutcome::Refused { code } => SubmitFailure::Refused { code },
        CallOutcome::DeclaredRefusal(refusal) => SubmitFailure::DeclaredRefusal(refusal),
        CallOutcome::Retryable { code, retry_after } => {
            SubmitFailure::Retryable { code, retry_after }
        }
        outcome => return outcome,
    };
    CallOutcome::SubmitFailed(failure)
}

/// `breg.start-proposal/v1` and `breg.submit-proposal/v1`, after the shared
/// Action preparation recovered the frozen start command. Submit sends a
/// second frozen command, the empty submit transition, under its own key
/// derived from the start key; both replay on every attempt.
pub(crate) async fn start(
    client: &BaseRegistryClient,
    action: &BRegActionBinding,
    invocation: &BRegActionInvocationRequest,
    key: &BRegIdempotencyKey,
    operation: Operation,
    call_as: CallAs,
) -> CallOutcome {
    let draft = match client.start_proposal(action, invocation, key).await {
        Ok(answer) => answer.value,
        Err(error) => return mutation_failure(error, call_as),
    };
    if operation != Operation::SubmitProposal {
        return receipt(&draft);
    }
    let Ok(submit_key) = BRegIdempotencyKey::parse(format!("{}:submit", key.as_str())) else {
        return CallOutcome::SubmitFailed(SubmitFailure::Refused {
            code: "invalid-command".into(),
        });
    };
    let prepared = match client.prepare_proposal(&draft, "submit", json!({}), &submit_key) {
        Ok(prepared) => prepared,
        Err(error) => return submit_failure(error, call_as),
    };
    match client.execute_proposal(&prepared).await {
        Ok(answer) => receipt(&answer.value),
        Err(error) => submit_failure(error, call_as),
    }
}

/// `breg.cancel-proposal/v1` preparation: freeze the cancel transition of
/// the current Proposal. No mutation is sent.
pub(crate) async fn prepare_cancel(
    client: &BaseRegistryClient,
    profile: &str,
    request: &CallRequest,
    call_as: CallAs,
) -> Result<Vec<u8>, CallOutcome> {
    let id = reference(request)?;
    let key = key(request)?;
    let proposal = current(client, profile, pinned(request)?, id)
        .await
        .map_err(|reading| reading.call_outcome(call_as))?;
    client
        .prepare_proposal(&proposal, "cancel", json!({}), &key)
        .map(|prepared| prepared.as_bytes().to_vec())
        .map_err(|error| failure(error, false, call_as))
}

/// `breg.cancel-proposal/v1` execution, up to its write: rebind the frozen
/// transition to a current read. A Proposal already cancelled, by this command
/// or by anyone, needs no further request and settles the step here.
pub(crate) async fn ready_cancel<'a>(
    service: &'a BaseRegistryClient,
    profile: &str,
    request: &CallRequest,
    prepared: &[u8],
    stated: Option<BaseRegistryClient>,
) -> Result<ReadyCall<'a>, CallOutcome> {
    let (id, expected) = (reference(request)?, pinned(request)?);
    let prepared =
        BRegPreparedProposal::from_slice(prepared).map_err(|_| refused("invalid-command"))?;
    let (client, call_as) = data_client(service, stated.as_ref());
    let proposal = current(client, profile, expected, id)
        .await
        .map_err(|reading| reading.call_outcome(call_as))?;
    if proposal.state() == BRegProposalState::Cancelled {
        return Err(receipt(&proposal));
    }
    let attempt = client
        .recover_proposal(&proposal, &prepared)
        .map_err(|_| refused("prepared-command-mismatch"))?;
    Ok(product_call(request.operation, None, async move {
        let (client, call_as) = data_client(service, stated.as_ref());
        match client.execute_proposal(&attempt).await {
            Ok(answer) => receipt(&answer.value),
            Err(error) => mutation_failure(error, call_as),
        }
    }))
}

/// One scheduled or early read of a followed Proposal.
pub(crate) async fn observe(
    client: &BaseRegistryClient,
    profile: &str,
    request: &CallRequest,
    accepted: &Value,
    call_as: CallAs,
) -> CompletionObservation {
    let (Ok(accepted), Some(expected)) = (
        serde_json::from_value::<Accepted>(accepted.clone()),
        request.operation_contract.as_ref(),
    ) else {
        return CompletionObservation::Hold {
            code: "completion-invalid-response".into(),
        };
    };
    match current(client, profile, expected, accepted.proposal_id).await {
        Ok(proposal) => match observation(&proposal) {
            Some(seen) => CompletionObservation::Followed {
                proposal: seen,
                read: Box::new(classify(request.operation, &accepted, &proposal)),
            },
            None => CompletionObservation::Hold {
                code: "completion-invalid-response".into(),
            },
        },
        Err(reading) => reading.wait_outcome(call_as),
    }
}

/// What the wait keeps from one answered read: the Proposal's state, turn,
/// submission version and any hand-off refusal code, and nothing else.
fn observation(proposal: &BRegProposal) -> Option<ProposalObservation> {
    let name = |value: Value| value.as_str().map(str::to_owned);
    Some(ProposalObservation {
        state: name(serde_json::to_value(proposal.state()).ok()?)?,
        turn: match proposal.turn() {
            Some(turn) => Some(name(serde_json::to_value(turn).ok()?)?),
            None => None,
        },
        submission_version: u64::from(proposal.submission_version()),
        handoff_refusal: proposal
            .handoff_refusal()
            .map(|code| code.as_str().to_owned()),
    })
}

fn unreadable() -> CompletionObservation {
    CompletionObservation::Hold {
        code: "proposal-unreadable".into(),
    }
}

/// The observation table of the product contract. Only a terminal state
/// settles; a blocked submitted Proposal holds before any return check, and an
/// unblocked follow of a submitted Proposal also ends when the run's own
/// submission comes back to its holder.
fn classify(
    operation: Operation,
    accepted: &Accepted,
    proposal: &BRegProposal,
) -> CompletionObservation {
    let submitted_by_run = operation == Operation::SubmitProposal;
    let outcome = match proposal.state() {
        BRegProposalState::Applied => "applied",
        BRegProposalState::Rejected => "rejected",
        BRegProposalState::Cancelled => "cancelled",
        BRegProposalState::Submitted => {
            if let Some(code) = blocked_submission_hold_code(proposal) {
                return CompletionObservation::Hold { code: code.into() };
            }
            if !submitted_by_run {
                return pending();
            }
            if proposal.submission_version() > accepted.submission_version {
                "returned"
            } else if proposal.handoff_refusal().is_some() {
                return CompletionObservation::Hold {
                    code: "proposal-handoff-refused".into(),
                };
            } else if proposal.turn() == Some(BRegProposalTurn::Party) {
                "returned"
            } else {
                return pending();
            }
        }
        BRegProposalState::Draft if !submitted_by_run => return pending(),
        BRegProposalState::Draft => "returned",
    };
    let mut settled = Map::new();
    settled.insert("outcome".into(), outcome.into());
    settled.insert("proposalId".into(), proposal.id().into());
    settled.insert(
        "submissionVersion".into(),
        proposal.submission_version().into(),
    );
    settled.insert("actionRevision".into(), proposal.action_revision().into());
    if let Some(decision) = proposal.decision() {
        match serde_json::to_value(decision) {
            Ok(decision) => {
                settled.insert("decision".into(), decision);
            }
            Err(_) => {
                return CompletionObservation::Hold {
                    code: "completion-invalid-response".into(),
                }
            }
        }
    }
    settled.insert(
        "input".into(),
        Value::Object(proposal.input().cloned().unwrap_or_default()),
    );
    CompletionObservation::Settled(Value::Object(settled))
}

fn pending() -> CompletionObservation {
    CompletionObservation::Pending { retry_after: None }
}

#[cfg(test)]
mod tests {
    use super::{failure, mutation_failure, CallOutcome, CompletionObservation, Reading};
    use crate::{breg_action::tests::problem, definition::CallAs, protocol::SubmitFailure};
    use registry_breg_client::{
        BRegProblemCode, BaseRegistryClient, BaseRegistryClientConfig, BaseRegistryClientError,
        TransportKind,
    };
    use serde_json::json;
    use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};

    #[test]
    fn not_held_on_an_observation_holds_the_wait_with_mandate_not_held() {
        let reading = Reading::Failed(problem(403, BRegProblemCode::ActingForNotHeld));
        let CompletionObservation::Hold { code } = reading.wait_outcome(CallAs::Party) else {
            panic!("a refused Proposal read must hold the wait");
        };
        assert_eq!(code, "mandate-not-held");
    }

    #[test]
    fn other_forbidden_answers_on_a_party_observation_stay_proposal_unreadable() {
        use BRegProblemCode::{ActingForNotHeld, ProposalSubjectNotCaller, ResourceNotFound};
        use BaseRegistryClientError::GatewayAnswer;
        use CallAs::{Party, Service};
        use Reading::{Failed, Ungranted};

        for (caller, reading) in [
            (Service, Failed(problem(403, ActingForNotHeld))),
            (Party, Ungranted),
            (Party, Failed(problem(401, ActingForNotHeld))),
            (Party, Failed(problem(403, ProposalSubjectNotCaller))),
            (Party, Failed(problem(404, ResourceNotFound))),
            (Party, Failed(GatewayAnswer { status: 403 })),
        ] {
            assert!(matches!(
                reading.wait_outcome(caller),
                CompletionObservation::Hold { code } if code == "proposal-unreadable"
            ));
        }
    }

    #[test]
    fn a_register_fault_on_a_party_observation_keeps_the_wait_pending() {
        use BaseRegistryClientError::{GatewayAnswer, Transport};

        for error in [
            GatewayAnswer { status: 408 },
            GatewayAnswer { status: 429 },
            GatewayAnswer { status: 503 },
            Transport {
                kind: TransportKind::Timeout,
            },
        ] {
            assert!(matches!(
                Reading::Failed(error).wait_outcome(CallAs::Party),
                CompletionObservation::Retryable { .. }
            ));
        }
    }

    #[test]
    fn a_service_refusal_distinguishes_an_accepted_draft_from_a_refused_start() {
        let error = problem(403, BRegProblemCode::ProfileNotAuthorized);
        let start = mutation_failure(error.clone(), CallAs::Service);
        let submit = super::submit_failure(error, CallAs::Service);
        assert!(matches!(start, CallOutcome::Refused { code } if code == "product-forbidden"));
        assert!(matches!(
            submit,
            CallOutcome::SubmitFailed(SubmitFailure::Refused { code }) if code == "product-forbidden"
        ));
    }

    #[test]
    fn a_mandate_refusal_distinguishes_an_accepted_draft_from_a_refused_start() {
        let error = problem(403, BRegProblemCode::ActingForNotHeld);
        let start = mutation_failure(error.clone(), CallAs::Party);
        let submit = super::submit_failure(error, CallAs::Party);
        assert!(matches!(
            start,
            CallOutcome::DeclaredRefusal(refusal) if refusal.refusal_code() == "mandate-not-held"
        ));
        assert!(matches!(
            submit,
            CallOutcome::SubmitFailed(SubmitFailure::DeclaredRefusal(refusal))
                if refusal.refusal_code() == "mandate-not-held"
        ));
    }

    #[test]
    fn a_definite_retryable_submit_failure_keeps_the_draft_but_an_unknown_submit_stays_unknown() {
        let transport = |kind| {
            super::submit_failure(BaseRegistryClientError::Transport { kind }, CallAs::Service)
        };
        assert!(matches!(
            transport(TransportKind::Connect),
            CallOutcome::SubmitFailed(SubmitFailure::Retryable { code, retry_after: None })
                if code == "transport-unavailable"
        ));
        assert!(matches!(
            transport(TransportKind::Timeout),
            CallOutcome::Uncertain { code } if code == "transport-uncertain"
        ));
        assert!(matches!(
            super::submit_failure(
                problem(410, BRegProblemCode::IdempotencyExpired),
                CallAs::Service
            ),
            CallOutcome::ReceiptExpired
        ));
    }

    #[test]
    fn proposal_reads_and_mutations_pass_only_the_typed_party_mandate_refusal() {
        use BRegProblemCode::{ActingForNotHeld, ProposalSubjectNotCaller};

        let classify = |call_as, status, code| {
            let error = problem(status, code);
            [
                Reading::Failed(error.clone()).call_outcome(call_as),
                mutation_failure(error, call_as),
            ]
        };
        for outcome in classify(CallAs::Party, 403, ActingForNotHeld) {
            assert!(matches!(
                outcome,
                CallOutcome::DeclaredRefusal(refusal) if refusal.refusal_code() == "mandate-not-held"
            ));
        }
        for (call_as, status, code) in [
            (CallAs::Service, 403, ActingForNotHeld),
            (CallAs::Service, 403, ProposalSubjectNotCaller),
            (CallAs::Party, 403, ProposalSubjectNotCaller),
            (CallAs::Party, 401, ActingForNotHeld),
        ] {
            for outcome in classify(call_as, status, code) {
                assert!(matches!(
                    outcome,
                    CallOutcome::Refused { code } if code == "product-forbidden"
                ));
            }
        }
    }

    #[tokio::test]
    async fn proposal_flattens_native_action_refusals_even_when_named_mandate_not_held() {
        // Only the client decoder can construct a BRegRefusalCode. Use a
        // credential-free mock exchange to obtain the typed error.
        for code in ["not-eligible", "mandate-not-held"] {
            let server = MockServer::start().await;
            let body = json!({
                "type": "https://id.registrystack.org/problems/registry-breg/action/refused",
                "title": "Unprocessable Entity",
                "status": 422,
                "code": "action.refused",
                "detail": "A declared refusal label.",
                "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                "refusalCode": code
            });
            Mock::given(method("GET"))
                .respond_with(
                    ResponseTemplate::new(422)
                        .insert_header(
                            "traceparent",
                            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                        )
                        .insert_header("cache-control", "no-store")
                        .set_body_raw(body.to_string(), "application/problem+json"),
                )
                .mount(&server)
                .await;
            let client = BaseRegistryClient::new(
                BaseRegistryClientConfig::new_without_peer_policy(server.uri().parse().unwrap()),
            )
            .unwrap();
            let error = client.health().await.unwrap_err();
            assert_eq!(error.problem_code(), Some(BRegProblemCode::ActionRefused));
            for call_as in [CallAs::Service, CallAs::Party] {
                assert!(matches!(
                    failure(error.clone(), true, call_as),
                    CallOutcome::DeclaredRefusal(refusal) if refusal.refusal_code() == code
                ));
                assert!(matches!(
                    Reading::Failed(error.clone()).call_outcome(call_as),
                    CallOutcome::Refused { code } if code == "product-refused"
                ));
                assert!(matches!(
                    mutation_failure(error.clone(), call_as),
                    CallOutcome::Refused { code } if code == "product-refused"
                ));
            }
        }
    }

    #[test]
    fn blocked_submission_classifier_covers_package_and_application_blocks() {
        let base = |state: &str, turn: &str| {
            let mut document = json!({
                "id": "00000000-0000-4000-8000-000000000001",
                "actionId": "update-item",
                "actionRevision": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "submissionVersion": 1,
                "revision": 2,
                "state": state,
                "turn": turn,
                "links": {
                    "self": {
                        "method": "GET",
                        "path": "/v1/proposals/00000000-0000-4000-8000-000000000001",
                        "accessProfile": "reader",
                        "operation": "get"
                    }
                }
            });
            if state != "draft" {
                document["effectDigest"] = json!(
                    "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                );
            }
            if state == "applied" {
                document["application"] = json!({
                    "applicationId": "00000000-0000-4000-8000-000000000002",
                    "submissionVersion": 1,
                    "effectDigest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                    "resultLinks": []
                });
            }
            document
        };
        let parse = |document: &serde_json::Value| {
            let bytes = serde_json::to_vec(document).unwrap();
            registry_breg_client::BRegProposal::from_slice(&bytes).expect("valid fixture")
        };

        let mut package_marker = base("submitted", "party");
        package_marker["blockedReason"] = json!("package-changed");
        assert_eq!(
            super::blocked_submission_hold_code(&parse(&package_marker)),
            Some(super::PROPOSAL_PACKAGE_CHANGED)
        );

        let mut package_status_only = base("submitted", "party");
        package_status_only["applicationStatus"] = json!({
            "mode": "manual",
            "state": "blocked",
            "reason": "package-changed",
            "recovery": "rebase"
        });
        assert_eq!(
            super::blocked_submission_hold_code(&parse(&package_status_only)),
            Some(super::PROPOSAL_PACKAGE_CHANGED)
        );

        for (reason, recovery, automatic) in [
            ("application-refused", "revise", false),
            ("application-refused", "correct-input", true),
            ("attempts-exhausted", "correct-input", true),
            ("target-outside-party", "cancel", true),
            ("transfer-refused", "cancel", true),
            ("dependency-outage", "retry", true),
            ("evidence-not-accepted", "revise", true),
            ("lease-expired", "retry", true),
        ] {
            let mut document = base("submitted", "party");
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
            document["applicationStatus"] = status;
            assert_eq!(
                super::blocked_submission_hold_code(&parse(&document)),
                Some(super::PROPOSAL_APPLICATION_BLOCKED),
                "blocked reason {reason}"
            );
        }

        for (state, reason) in [
            ("pending", "dependency-outage"),
            ("applying", "lease-expired"),
        ] {
            let mut document = base("submitted", "nobody");
            document["applicationStatus"] = json!({
                "mode": "automatic",
                "state": state,
                "reason": reason,
                "recovery": "retry",
                "automaticRetry": {"scheduled": true, "attempts": 1, "maximumAttempts": 3}
            });
            assert_eq!(
                super::blocked_submission_hold_code(&parse(&document)),
                None,
                "active {state} retry is not blocked"
            );
        }

        for (state, turn) in [
            ("submitted", "party"),
            ("draft", "party"),
            ("applied", "nobody"),
            ("rejected", "nobody"),
            ("cancelled", "nobody"),
        ] {
            assert_eq!(
                super::blocked_submission_hold_code(&parse(&base(state, turn))),
                None
            );
        }

        // A reason holds on its own, whoever acts next and whether or not this
        // release knows it.
        for reason in ["review-ended", "unknown-block"] {
            for turn in ["party", "official", "nobody"] {
                let mut document = base("submitted", turn);
                document["blockedReason"] = json!(reason);
                assert_eq!(
                    super::blocked_submission_hold_code(&parse(&document)),
                    Some(super::PROPOSAL_APPLICATION_BLOCKED),
                    "{reason} on turn {turn}"
                );
            }
        }
        let mut malformed = package_marker;
        malformed["blockedReason"] = json!("Unknown block");
        assert!(registry_breg_client::BRegProposal::from_slice(
            &serde_json::to_vec(&malformed).unwrap()
        )
        .is_err());

        assert_eq!(
            super::blocked_hold_code(super::PROPOSAL_PACKAGE_CHANGED),
            Some(super::PROPOSAL_PACKAGE_CHANGED)
        );
        assert_eq!(
            super::blocked_hold_code(super::PROPOSAL_APPLICATION_BLOCKED),
            Some(super::PROPOSAL_APPLICATION_BLOCKED)
        );
        for other in [
            "proposal-blocked",
            "invalid-response",
            "proposal-handoff-refused",
            "Bearer secret-canary",
        ] {
            assert_eq!(super::blocked_hold_code(other), None);
        }
    }
}
