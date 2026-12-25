// SPDX-License-Identifier: Apache-2.0
//! Durable handoff for one exact configured BReg Action.
//!
//! The BReg client owns metadata promotion, target conditions, exact recovery
//! and receipt validation. Preparation reads current authority but sends no
//! mutation. Saved bytes are inert and must be protected with the command.

use registry_breg_client::{
    BRegActionBinding, BRegActionInvocationRequest, BRegActionMode,
    BRegActionTargetConditionsRequest, BRegIdempotencyKey, BRegMetadata, BRegPreparedAction,
    BRegProblemCode, BaseRegistryClient, BaseRegistryClientError, TransportKind,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    adapters::{product_call, refused, retryable, token_failure, unresolved},
    definition::{CallAs, MANDATE_NOT_HELD},
    protocol::{
        CallOutcome, CallRequest, DeclaredRefusal, Operation, ReadyCall, ReconciliationOutcome,
        RegisterChange,
    },
};

/// Package-pinned specialization exported by the owning BReg compiler.
/// Current caller metadata must promote the same Action before every attempt,
/// or an Action that lists this one as a revision it continues from.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ActionContract {
    pub action_id: String,
    pub action_revision: String,
    #[cfg_attr(feature = "schema", schemars(with = "String", extend("enum" = ["immediate", "proposal"])))]
    pub mode: BRegActionMode,
}

impl ActionContract {
    /// Whether BReg would accept a call that was reviewed with this contract.
    pub(crate) fn is_current(&self, revision: &str, mode: BRegActionMode) -> bool {
        self.action_revision == revision && self.mode == mode
    }

    /// Whether BReg says that the current Action goes on from this contract.
    fn is_continued_by(&self, action: &BRegActionBinding) -> bool {
        self.mode == action.mode()
            && action
                .continues_from()
                .iter()
                .any(|earlier| earlier.definition_revision() == self.action_revision)
    }
}

/// The reasons that the register, as it is now, does not take a saved command.
/// The refused attempt wrote nothing. The run waits for a person, because the
/// register can take the same command again later.
pub(crate) const REGISTER_HOLDS: [&str; 3] = [
    "action-contract-changed",
    "action-unavailable",
    "prepared-command-mismatch",
];

/// Why the current metadata does not carry the saved contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ContractMismatch {
    /// The access profile does not see the Action.
    NotOffered,
    Changed,
}

/// The current Action of a saved contract: the same one, or one that continues
/// from it. The call and `check-actions` both compare with this function.
pub(crate) fn current_action(
    metadata: &BRegMetadata,
    profile: &str,
    expected: &ActionContract,
) -> Result<BRegActionBinding, ContractMismatch> {
    let action = metadata
        .select_action(&expected.action_id, profile)
        .map_err(|_| ContractMismatch::NotOffered)?;
    if expected.is_current(action.definition_revision(), action.mode())
        || expected.is_continued_by(&action)
    {
        Ok(action)
    } else {
        Err(ContractMismatch::Changed)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct ActionInput {
    input: Map<String, Value>,
    #[serde(default)]
    preconditions: Option<Value>,
}

fn input(request: &CallRequest) -> Result<(ActionInput, BRegIdempotencyKey), CallOutcome> {
    if !matches!(
        request.operation,
        Operation::InvokeBregAction | Operation::StartProposal | Operation::SubmitProposal
    ) {
        return Err(refused("invalid-command"));
    }
    let input =
        serde_json::from_value(request.input.clone()).map_err(|_| refused("invalid-command"))?;
    let key = request
        .idempotency_key
        .as_deref()
        .ok_or_else(|| refused("invalid-command"))?;
    let key = BRegIdempotencyKey::parse(key).map_err(|_| refused("invalid-command"))?;
    Ok((input, key))
}

fn declared_refusal(
    mutation: bool,
    status: Option<u16>,
    problem: Option<BRegProblemCode>,
    refusal_code: Option<&str>,
) -> Option<DeclaredRefusal> {
    (mutation && status == Some(422) && problem == Some(BRegProblemCode::ActionRefused))
        .then_some(refusal_code)
        .flatten()
        .and_then(DeclaredRefusal::new)
}

pub(crate) fn failure(
    error: BaseRegistryClientError,
    mutation: bool,
    call_as: CallAs,
) -> CallOutcome {
    if mutation && error.problem_code() == Some(BRegProblemCode::IdempotencyExpired) {
        return CallOutcome::ReceiptExpired;
    }
    if mutation && error.is_outcome_unknown() {
        return CallOutcome::Uncertain {
            code: "transport-uncertain".into(),
        };
    }
    if let Some(refusal) = declared_refusal(
        mutation,
        error.status(),
        error.problem_code(),
        error.refusal_code().map(|code| code.as_str()),
    ) {
        return CallOutcome::DeclaredRefusal(refusal);
    }
    match error {
        BaseRegistryClientError::Token(error) => token_failure(&error),
        BaseRegistryClientError::Transport {
            kind: TransportKind::ResponseTooLarge,
        } => refused("invalid-response"),
        BaseRegistryClientError::Transport { .. } => retryable("transport-unavailable"),
        error if error.status() == Some(429) => retryable("rate-limited"),
        error if call_as == CallAs::Party && error.status() == Some(403) => {
            match error.problem_code() {
                Some(BRegProblemCode::ActingForNotHeld) => DeclaredRefusal::new(MANDATE_NOT_HELD)
                    .map(CallOutcome::DeclaredRefusal)
                    .unwrap_or_else(|| refused("invalid-response")),
                _ => refused("product-forbidden"),
            }
        }
        BaseRegistryClientError::Problem {
            status: 401 | 403, ..
        } => refused("product-forbidden"),
        BaseRegistryClientError::Problem { status: 404, .. } => refused("product-not-found"),
        error
            if !mutation
                && error
                    .status()
                    .is_some_and(|status| status == 408 || status >= 500) =>
        {
            retryable("transport-unavailable")
        }
        BaseRegistryClientError::InvalidRequest { .. } => refused("invalid-command"),
        BaseRegistryClientError::Protocol { .. } | BaseRegistryClientError::DevelopmentPeer => {
            refused("invalid-response")
        }
        _ => refused("product-refused"),
    }
}

/// The metadata that the configured access profile sees.
pub(crate) async fn metadata(
    client: &BaseRegistryClient,
    profile: &str,
) -> Result<BRegMetadata, CallOutcome> {
    crate::adapters::breg_metadata_client(client)
        .map_err(|error| failure(error, false, CallAs::Service))?
        .registry_contract(Some(profile))
        .await
        .map_err(|error| match error.status() {
            Some(403) => refused("product-forbidden"),
            _ => failure(error, false, CallAs::Service),
        })
        .map(|complete| complete.value)
}

async fn binding(
    client: &BaseRegistryClient,
    profile: &str,
    operation: Operation,
    expected: &ActionContract,
) -> Result<BRegActionBinding, CallOutcome> {
    let action = current_action(&metadata(client, profile).await?, profile, expected).map_err(
        |mismatch| match mismatch {
            ContractMismatch::NotOffered => refused("action-unavailable"),
            ContractMismatch::Changed => refused("action-contract-changed"),
        },
    )?;
    // Invoke changes a Record at once; start and submit open a Proposal that
    // BReg's review authority decides. Neither runs the other mode's Action.
    let wanted = if operation == Operation::InvokeBregAction {
        BRegActionMode::Immediate
    } else {
        BRegActionMode::Proposal
    };
    if action.mode() != wanted {
        return Err(refused("action-unavailable"));
    }
    Ok(action)
}

// Only data requests use the stated client. Metadata always uses the service.
pub(crate) fn data_client<'a>(
    service: &'a BaseRegistryClient,
    stated: Option<&'a BaseRegistryClient>,
) -> (&'a BaseRegistryClient, CallAs) {
    match stated {
        Some(client) => (client, CallAs::Party),
        None => (service, CallAs::Service),
    }
}

/// Prepare exact client-owned evidence before durable dispatch. The configured
/// service profile owns authority; caller input cannot select another profile.
pub async fn prepare(
    client: &BaseRegistryClient,
    profile: &str,
    request: &CallRequest,
) -> Result<Vec<u8>, CallOutcome> {
    prepare_as(client, profile, request, None).await
}

pub(crate) async fn prepare_as(
    service: &BaseRegistryClient,
    profile: &str,
    request: &CallRequest,
    stated: Option<&BaseRegistryClient>,
) -> Result<Vec<u8>, CallOutcome> {
    prepare_action(service, profile, request, stated, None).await
}

pub(crate) async fn prepare_action(
    service: &BaseRegistryClient,
    profile: &str,
    request: &CallRequest,
    stated: Option<&BaseRegistryClient>,
    reviewed: Option<(&str, &str)>,
) -> Result<Vec<u8>, CallOutcome> {
    let (input, key) = input(request)?;
    let expected = request
        .operation_contract
        .as_ref()
        .ok_or_else(|| refused("action-contract-missing"))?;
    let action = binding(service, profile, request.operation, expected).await?;
    if let Some((target, record_type)) = reviewed {
        if request.operation != Operation::InvokeBregAction
            || action.required_condition_keys().len() != 1
            || !action.required_condition_keys().contains(target)
            || !action.reference_inputs().iter().any(|input| {
                input.api_name() == target && input.target_record_type() == record_type
            })
        {
            return Err(refused("target-conditions-mismatch"));
        }
    }
    let (client, call_as) = data_client(service, stated);
    BRegActionInvocationRequest::validate_inputs(&action, &input.input)
        .map_err(|_| refused("invalid-command"))?;
    let conditions = if action.required_condition_keys().is_empty() {
        None
    } else {
        let targets = action
            .required_condition_keys()
            .iter()
            .map(|name| {
                input
                    .input
                    .get(name)
                    .cloned()
                    .map(|value| (name.clone(), value))
            })
            .collect::<Option<Map<_, _>>>()
            .ok_or_else(|| refused("invalid-command"))?;
        let conditions_request = BRegActionTargetConditionsRequest::new(&action, targets)
            .map_err(|_| refused("invalid-command"))?;
        Some(
            client
                .action_target_conditions(&action, &conditions_request)
                .await
                .map_err(|error| failure(error, false, call_as))?
                .value,
        )
    };
    if input.preconditions.as_ref().is_some_and(|expected| {
        conditions
            .as_ref()
            .and_then(|conditions| serde_json::to_value(conditions).ok())
            .and_then(|value| value.get("preconditions").cloned())
            .as_ref()
            != Some(expected)
    }) {
        return Err(refused("target-conditions-mismatch"));
    }
    let invocation = BRegActionInvocationRequest::new(&action, input.input, conditions.as_ref())
        .map_err(|_| refused("invalid-command"))?;
    client
        .prepare_action(&action, &invocation, &key)
        .map(|prepared| prepared.as_bytes().to_vec())
        .map_err(|error| failure(error, false, call_as))
}

/// Why a receipt lookup gave nothing usable. An outage or a missing token can
/// pass. Every other refusal comes again.
fn lookup_failure(outcome: &CallOutcome) -> ReconciliationOutcome {
    unresolved(match outcome {
        CallOutcome::Retryable { .. } => "observation-unavailable",
        CallOutcome::Refused { code } if code == "credential-refused" => "observation-unavailable",
        _ => "observation-refused",
    })
}

/// Lookup only. The prepared bytes bind the exact target conditions and
/// key. Never prepare again and never fall back to invoking on a miss. Only
/// BReg's own answer about the receipt says that it cannot be matched.
pub(crate) async fn receipt(
    client: &BaseRegistryClient,
    profile: &str,
    request: &CallRequest,
    prepared: &[u8],
) -> ReconciliationOutcome {
    if request.operation != Operation::InvokeBregAction {
        return unresolved("invalid-command");
    }
    let (Ok((input, key)), Ok(original), Some(expected)) = (
        input(request),
        BRegPreparedAction::from_slice(prepared),
        request.operation_contract.as_ref(),
    ) else {
        return unresolved("invalid-command");
    };
    let action = match binding(client, profile, request.operation, expected).await {
        Ok(action) => action,
        Err(outcome) => return lookup_failure(&outcome),
    };
    match client
        .lookup_action_receipt(&action, &original, &input.input, &key)
        .await
    {
        Ok(answer) => match serde_json::to_value(answer.value) {
            Ok(value) => ReconciliationOutcome::Confirmed(value),
            Err(_) => unresolved("invalid-observation"),
        },
        // BReg answers a lookup that finds no receipt with a mutation conflict.
        Err(error)
            if matches!(
                error.problem_code(),
                Some(
                    BRegProblemCode::MutationConflict
                        | BRegProblemCode::IdempotencyConflict
                        | BRegProblemCode::IdempotencyExpired
                )
            ) =>
        {
            unresolved("receipt-unresolved")
        }
        Err(error) => lookup_failure(&failure(error, false, CallAs::Service)),
    }
}

/// Rebind saved evidence to fresh caller-filtered metadata and perform exactly
/// the original invocation. This never fetches replacement target conditions.
/// It keeps no journal, so it sends nothing over a change of the register. The
/// configured client must disable internal mutation retries.
pub async fn execute(
    client: &BaseRegistryClient,
    profile: &str,
    request: &CallRequest,
    prepared: &[u8],
) -> CallOutcome {
    match ready(client, profile, request, prepared, None).await {
        Ok(call) => call.go().await,
        Err(outcome) => outcome,
    }
}

/// The same command, up to its write. The register is compared here, and the
/// write that follows uses the Action that this comparison returned. A register
/// that continues from the one the command was prepared under is admitted, and
/// the call then names the change.
pub(crate) async fn ready<'a>(
    service: &'a BaseRegistryClient,
    profile: &str,
    request: &CallRequest,
    prepared: &[u8],
    stated: Option<BaseRegistryClient>,
) -> Result<ReadyCall<'a>, CallOutcome> {
    let (input, key) = input(request)?;
    let prepared =
        BRegPreparedAction::from_slice(prepared).map_err(|_| refused("invalid-command"))?;
    let expected = request
        .operation_contract
        .as_ref()
        .ok_or_else(|| refused("action-contract-missing"))?;
    let action = binding(service, profile, request.operation, expected).await?;
    let invocation = data_client(service, stated.as_ref())
        .0
        .recover_continued_action(&action, &prepared, &input.input, &key)
        .map_err(|_| refused("prepared-command-mismatch"))?;
    let earlier = invocation.prepared_under();
    let change = (earlier.is_some() || expected.action_revision != action.definition_revision())
        .then(|| RegisterChange {
            reviewed_action_revision: expected.action_revision.clone(),
            current_action_revision: action.definition_revision().to_owned(),
            prepared_registry_revision: earlier
                .map_or(action.registry_revision(), |register| {
                    register.registry_revision()
                })
                .to_owned(),
            current_registry_revision: action.registry_revision().to_owned(),
        });
    let operation = request.operation;
    Ok(product_call(operation, None, async move {
        let (client, call_as) = data_client(service, stated.as_ref());
        if operation != Operation::InvokeBregAction {
            return crate::breg_proposal::start(
                client,
                &action,
                &invocation,
                &key,
                operation,
                call_as,
            )
            .await;
        }
        match client.invoke_action(&action, &invocation, &key).await {
            Ok(answer) => match serde_json::to_value(answer.value) {
                Ok(value) => CallOutcome::Success(value),
                Err(_) => CallOutcome::Uncertain {
                    code: "invalid-response".into(),
                },
            },
            Err(error) => failure(error, true, call_as),
        }
    })
    .over(change))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{declared_refusal, failure};
    use crate::{definition::CallAs, protocol::CallOutcome};
    use registry_breg_client::{BRegProblemCode, BRegProtocolFailure, BaseRegistryClientError};
    use registry_platform_httpsec::TraceId;

    pub(crate) fn problem(status: u16, code: BRegProblemCode) -> BaseRegistryClientError {
        BaseRegistryClientError::Problem {
            status,
            code,
            trace_id: TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap(),
            field_path: None,
            constraint: None,
            refusal_code: None,
            field_rule_constraint: None,
            rule: None,
        }
    }

    #[test]
    fn a_party_action_refusal_keeps_its_own_code_and_only_the_typed_403_is_mandate_not_held() {
        use BRegProblemCode::{ActingForNotHeld, ActionRefused, ProfileNotAuthorized};

        let native =
            declared_refusal(true, Some(422), Some(ActionRefused), Some("invalid-reason")).unwrap();
        assert_eq!(native.refusal_code(), "invalid-reason");
        let party_failure = |code| failure(problem(403, code), true, CallAs::Party);
        assert!(matches!(
            party_failure(ActingForNotHeld),
            CallOutcome::DeclaredRefusal(refusal) if refusal.refusal_code() == "mandate-not-held"
        ));
        assert!(matches!(
            party_failure(ProfileNotAuthorized),
            CallOutcome::Refused { code } if code == "product-forbidden"
        ));
    }

    #[test]
    fn only_a_party_call_with_a_typed_not_held_403_declares_a_mandate_refusal() {
        use BRegProblemCode::{ActingForNotHeld, ProfileNotAuthorized};

        for mutation in [false, true] {
            assert!(matches!(
                failure(problem(403, ActingForNotHeld), mutation, CallAs::Party),
                CallOutcome::DeclaredRefusal(refusal) if refusal.refusal_code() == "mandate-not-held"
            ));
            for (call_as, status, code) in [
                (CallAs::Service, 403, ActingForNotHeld),
                (CallAs::Service, 403, ProfileNotAuthorized),
                (CallAs::Party, 403, ProfileNotAuthorized),
                (CallAs::Party, 401, ActingForNotHeld),
            ] {
                assert!(
                    matches!(
                        failure(problem(status, code), mutation, call_as),
                        CallOutcome::Refused { code } if code == "product-forbidden"
                    ),
                    "{call_as:?} mutation={mutation} {status} {code:?}"
                );
            }
        }
    }

    #[test]
    fn local_invalid_commands_and_post_send_protocol_failures_keep_distinct_outcomes() {
        assert!(matches!(
            failure(
                BaseRegistryClientError::InvalidRequest {
                    reason: "synthetic local preparation refusal"
                },
                true,
                CallAs::Service
            ),
            CallOutcome::Refused { code } if code == "invalid-command"
        ));
        for status in [200, 201] {
            assert!(matches!(
                failure(
                    BaseRegistryClientError::Protocol {
                        status,
                        failure: BRegProtocolFailure::Body,
                        trace_id: None,
                        metadata: None,
                    },
                    true,
                    CallAs::Service
                ),
                CallOutcome::Uncertain { code } if code == "transport-uncertain"
            ));
        }
    }

    // BReg wrote nothing, and a repeat would get the same answer.
    #[test]
    fn a_write_that_needs_a_proposal_is_refused_once() {
        let required = problem(409, BRegProblemCode::MutationProposalRequired);
        assert!(!required.is_outcome_unknown());
        for call_as in [CallAs::Service, CallAs::Party] {
            assert!(matches!(
                failure(
                    problem(409, BRegProblemCode::MutationProposalRequired),
                    true,
                    call_as
                ),
                CallOutcome::Refused { code } if code == "product-refused"
            ));
        }
    }

    #[test]
    fn a_development_peer_is_refused_as_an_invalid_response() {
        assert!(matches!(
            failure(BaseRegistryClientError::DevelopmentPeer, false, CallAs::Service),
            CallOutcome::Refused { code } if code == "invalid-response"
        ));
    }

    #[test]
    fn declared_refusal_classification_requires_every_typed_execution_guard() {
        let classify = |mutation, status, problem, code| {
            declared_refusal(mutation, status, problem, code)
                .map(|refusal| refusal.refusal_code().to_owned())
        };
        let refused = Some(BRegProblemCode::ActionRefused);
        assert_eq!(
            classify(true, Some(422), refused, Some("not-eligible")),
            Some("not-eligible".to_owned())
        );
        for refusal in [
            classify(false, Some(422), refused, Some("not-eligible")),
            classify(true, Some(409), refused, Some("not-eligible")),
            classify(
                true,
                Some(422),
                Some(BRegProblemCode::PreconditionFailed),
                Some("not-eligible"),
            ),
            classify(true, Some(422), refused, None),
            classify(true, Some(422), refused, Some("line\nbreak")),
            classify(true, Some(422), refused, Some(&"x".repeat(129))),
        ] {
            assert_eq!(refusal, None);
        }
    }
}
