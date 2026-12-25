// SPDX-License-Identifier: Apache-2.0
//! The Casework review producer binding. One connection is one producer: it
//! submits review requests, cancels them, and reads their results with the
//! producer's own credential. Casework owns the review; Coordinator holds only
//! the accepted request a call step returned.

use std::sync::Arc;

use crate::event_trigger::IngressKeys;
use registry_casework_client::{
    submission_digest, CaseworkAuth, CaseworkClient, CaseworkClientError, CaseworkProblemCode,
    ReviewCancelRequest, ReviewCreateRequest, ReviewRequestAccepted, ReviewResultResponse,
    ReviewValidationReason,
};
use registry_platform_httputil::client::{BearerToken, PrivateKeyJwt, RetryAfter, TokenProvider};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    adapters::{command_input, command_key, product_call, refused, retryable, token_failure},
    own_work::{
        CASEWORK_CONTRACT_DIFFERS, CASEWORK_TOO_OLD, OFFICE_POLICY_CHANGED, QUESTION_CHANGED,
        REVIEW_POLICY_DIFFERS,
    },
    protocol::{CallOutcome, CallRequest, CompletionObservation, Operation, ReadyCall},
    store::RESULT_EXPIRED,
};

/// The input of `cancel-review-request`: the accepted request a submit step
/// returned and the reason Casework records with the cancellation.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(crate) struct CancelReviewInput {
    request: ReviewRequestAccepted,
    reason: String,
}

/// Verified delivery keys and routing binding for Casework completions.
pub(crate) struct CompletionSender {
    pub(crate) ingress: IngressKeys,
    pub(crate) recipient: String,
}

pub(crate) struct CaseworkConnection {
    client: CaseworkClient,
    tokens: Arc<PrivateKeyJwt>,
    profile: String,
    producer: String,
    completion: Option<CompletionSender>,
    result_check_seconds: u32,
}

impl CaseworkConnection {
    pub(crate) fn new(
        client: CaseworkClient,
        tokens: PrivateKeyJwt,
        profile: String,
        producer: String,
        completion: Option<CompletionSender>,
        result_check_seconds: u32,
    ) -> Self {
        Self {
            client,
            tokens: Arc::new(tokens),
            profile,
            producer,
            completion,
            result_check_seconds,
        }
    }

    pub(crate) fn result_check_seconds(&self) -> u32 {
        self.result_check_seconds
    }

    pub(crate) fn completion(&self) -> Option<&CompletionSender> {
        self.completion.as_ref()
    }

    /// Read the result of an accepted request. The client holds a 200 answer
    /// to the accepted request's identifier, subject, policy and submission
    /// digest, so a result for anything else is refused as invalid-response.
    pub(crate) async fn read_result(&self, accepted: &Value) -> CompletionObservation {
        let Ok(accepted) = serde_json::from_value::<ReviewRequestAccepted>(accepted.clone()) else {
            return CompletionObservation::from_failure(refused("invalid-command"));
        };
        let token = match self.tokens.bearer_token().await {
            Ok(token) => token,
            Err(error) => return CompletionObservation::from_failure(token_failure(&error)),
        };
        let observation = self
            .client
            .review_result_observation(CaseworkAuth::new(&token, &self.profile), &accepted)
            .await;
        match observation.outcome {
            Ok(ReviewResultResponse::Available(answer)) => match serde_json::to_value(answer.value)
            {
                Ok(value) => CompletionObservation::Settled(value),
                Err(_) => CompletionObservation::from_failure(refused("invalid-response")),
            },
            Ok(ReviewResultResponse::Pending { .. }) => {
                match observation_hint(&observation.retry_after) {
                    Ok(retry_after) => CompletionObservation::Pending { retry_after },
                    Err(()) => CompletionObservation::Hold {
                        code: "completion-unusable-retry-after".into(),
                    },
                }
            }
            Ok(ReviewResultResponse::ConcealedOrUnknown { .. }) => CompletionObservation::Hold {
                code: "review-request-unknown".into(),
            },
            Ok(ReviewResultResponse::Expired { .. }) => CompletionObservation::Hold {
                code: "review-result-expired".into(),
            },
            Err(error) => {
                let mut result = CompletionObservation::from_failure(read_failure(error));
                if let CompletionObservation::Retryable { retry_after, .. } = &mut result {
                    match observation_hint(&observation.retry_after) {
                        Ok(hint) => *retry_after = hint,
                        Err(()) => {
                            return CompletionObservation::Hold {
                                code: "completion-unusable-retry-after".into(),
                            }
                        }
                    }
                }
                result
            }
        }
    }

    /// A command of the producer, signed in. The token goes with the call.
    pub(crate) async fn ready<'a>(
        &'a self,
        request: &'a CallRequest,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        let key = command_key(request)?;
        match request.operation {
            Operation::SubmitReviewRequest => {
                let input: ReviewCreateRequest = command_input(request)?;
                // Casework binds the digest to the producer and to the
                // subject's source namespace, so a recovered acceptance for
                // other content or another producer is never taken as this one.
                let expected = submission_digest(&self.producer, &input.subject.source, &input)
                    .map_err(|_| refused("invalid-command"))?;
                let token = self.token().await?;
                let caller = token.caller_digest();
                Ok(product_call(request.operation, caller, async move {
                    match self
                        .client
                        .create_or_recover_review_request(
                            CaseworkAuth::new(&token, &self.profile),
                            key,
                            &input,
                            &expected,
                        )
                        .await
                    {
                        Ok(answer) => success(answer.value),
                        Err(error) => match own_work_refusal(&input, &error) {
                            Some(reason) => refused(reason),
                            None => failure(error),
                        },
                    }
                }))
            }
            Operation::CancelReviewRequest => {
                let input: CancelReviewInput = command_input(request)?;
                let cancellation = ReviewCancelRequest {
                    subject: input.request.subject.clone(),
                    reason: input.reason,
                };
                let accepted = input.request;
                let token = self.token().await?;
                let caller = token.caller_digest();
                // A request that already ended answers `already-terminal`
                // with its result; either answer leaves nothing to withdraw.
                Ok(product_call(request.operation, caller, async move {
                    match self
                        .client
                        .cancel_review_request(
                            CaseworkAuth::new(&token, &self.profile),
                            &accepted,
                            key,
                            &cancellation,
                        )
                        .await
                    {
                        Ok(answer) => success(answer.value),
                        Err(error) => withdrawal_failure(error),
                    }
                }))
            }
            _ => Err(refused("operation-unbound")),
        }
    }

    async fn token(&self) -> Result<BearerToken, CallOutcome> {
        self.tokens
            .bearer_token()
            .await
            .map_err(|error| token_failure(&error))
    }
}

fn observation_hint(hint: &RetryAfter) -> std::result::Result<Option<std::time::Duration>, ()> {
    match hint {
        RetryAfter::Absent => Ok(None),
        RetryAfter::Seconds(seconds) if *seconds <= 86400 => {
            Ok(Some(std::time::Duration::from_secs(*seconds)))
        }
        _ => Err(()),
    }
}

fn success<T: serde::Serialize>(value: T) -> CallOutcome {
    match serde_json::to_value(value) {
        Ok(value) => CallOutcome::Success(value),
        Err(_) => CallOutcome::Uncertain {
            code: "invalid-response".into(),
        },
    }
}

/// A result read changes nothing, so an answer that cannot be read is refused
/// rather than held, and an outage repeats the read, including one an
/// intermediary answers outside Casework's catalogue.
fn read_failure(error: CaseworkClientError) -> CallOutcome {
    match error {
        CaseworkClientError::Transport { .. } => retryable("transport-unavailable"),
        CaseworkClientError::Problem { status: 429, .. }
        | CaseworkClientError::Protocol { status: 429, .. } => retryable("rate-limited"),
        CaseworkClientError::Problem { status, .. }
        | CaseworkClientError::Protocol { status, .. }
            if status == 408 || status >= 500 =>
        {
            retryable("transport-unavailable")
        }
        CaseworkClientError::Protocol { .. } | CaseworkClientError::DevelopmentPeer => {
            refused("invalid-response")
        }
        CaseworkClientError::Problem {
            status: 401 | 403, ..
        } => refused("product-forbidden"),
        CaseworkClientError::InvalidRequest { .. } => refused("invalid-command"),
        _ => refused("product-refused"),
    }
}

/// Casework repeats its first reply to a withdrawal under the same key, so an
/// exchange whose outcome is unknown is sent again by itself. An answer that
/// does not match the request still holds the step, and so does a request
/// whose result Casework no longer keeps: nothing can tell who came first.
fn withdrawal_failure(error: CaseworkClientError) -> CallOutcome {
    match error {
        // An intermediary answered instead of Casework.
        CaseworkClientError::Protocol { status, .. }
            if status == 408 || status == 429 || status >= 500 =>
        {
            unclear("transport-uncertain")
        }
        CaseworkClientError::Problem {
            code: CaseworkProblemCode::ReviewResultExpired,
            ..
        } => refused("review-result-expired"),
        error => match failure(error) {
            CallOutcome::Uncertain { code } if code == "transport-uncertain" => unclear(&code),
            outcome => outcome,
        },
    }
}

fn unclear(code: &str) -> CallOutcome {
    CallOutcome::UncertainRetryable {
        code: code.to_owned(),
        retry_after: None,
    }
}

/// Why Casework refused a question that the procedure's owner wrote. A person
/// can remove each of these reasons, so the run is held for them. A request
/// without `work` keeps the outcome of [`failure`].
fn own_work_refusal(
    request: &ReviewCreateRequest,
    error: &CaseworkClientError,
) -> Option<&'static str> {
    request.work.as_ref()?;
    let CaseworkClientError::Problem {
        code, validation, ..
    } = error
    else {
        return None;
    };
    match code {
        // A Casework from before `work` refuses exactly this member.
        CaseworkProblemCode::RequestUnprocessable
            if validation.as_ref().is_some_and(|refused| {
                refused.path == "$.work" && refused.reason == ReviewValidationReason::SchemaMismatch
            }) =>
        {
            Some(CASEWORK_TOO_OLD)
        }
        CaseworkProblemCode::ReviewSubmissionConflict => Some(QUESTION_CHANGED),
        CaseworkProblemCode::ReviewResultExpired => Some(RESULT_EXPIRED),
        // The request fits the contract, so what it refuses is a value or the
        // policy itself. A policy that was removed or taken from this producer
        // is refused as an operation it may not perform.
        CaseworkProblemCode::RequestInvalid
        | CaseworkProblemCode::OperationNotAuthorized
        | CaseworkProblemCode::ReviewPolicyMismatch => Some(OFFICE_POLICY_CHANGED),
        _ => None,
    }
}

/// Both review calls are keyed mutations: an answer that does not match the
/// request, or an exchange whose outcome is unknown, holds the step for the
/// same-key recovery an operator chooses.
fn failure(error: CaseworkClientError) -> CallOutcome {
    match error {
        CaseworkClientError::Protocol { .. } | CaseworkClientError::DevelopmentPeer => {
            CallOutcome::Uncertain {
                code: "invalid-response".into(),
            }
        }
        CaseworkClientError::Problem {
            code: CaseworkProblemCode::IdempotencyExpired,
            ..
        } => CallOutcome::ReceiptExpired,
        // What Coordinator sends fits its own copy of the contract. A Casework
        // that cannot read it is another version, and an upgrade puts that
        // right, so the case waits and never ends for it.
        CaseworkClientError::Problem {
            code: CaseworkProblemCode::RequestUnprocessable,
            ..
        } => refused(CASEWORK_CONTRACT_DIFFERS),
        CaseworkClientError::Problem {
            code: CaseworkProblemCode::ReviewPolicyMismatch,
            ..
        } => refused(REVIEW_POLICY_DIFFERS),
        error if error.is_outcome_unknown() => CallOutcome::Uncertain {
            code: "transport-uncertain".into(),
        },
        CaseworkClientError::Transport { .. } => retryable("transport-unavailable"),
        CaseworkClientError::Problem { status: 429, .. } => retryable("rate-limited"),
        CaseworkClientError::Problem {
            status: 401 | 403, ..
        } => refused("product-forbidden"),
        CaseworkClientError::Problem { status: 404, .. } => refused("product-not-found"),
        CaseworkClientError::InvalidRequest { .. } => refused("invalid-command"),
        _ => refused("product-refused"),
    }
}

#[cfg(test)]
mod tests {
    use super::{failure, read_failure, withdrawal_failure};
    use crate::protocol::CallOutcome;
    use registry_casework_client::{CaseworkClientError, CaseworkProtocolFailure};

    #[test]
    fn a_development_peer_read_is_refused_as_an_invalid_response() {
        assert!(matches!(
            read_failure(CaseworkClientError::DevelopmentPeer),
            CallOutcome::Refused { code } if code == "invalid-response"
        ));
    }

    #[test]
    fn a_development_peer_on_a_keyed_review_call_holds_the_step_as_an_invalid_response() {
        assert!(matches!(
            failure(CaseworkClientError::DevelopmentPeer),
            CallOutcome::Uncertain { code } if code == "invalid-response"
        ));
    }

    #[test]
    fn only_an_unclear_reply_to_a_withdrawal_is_sent_again() {
        let protocol = |status| CaseworkClientError::Protocol {
            status,
            failure: CaseworkProtocolFailure::Status,
            trace_id: None,
        };
        for status in [408, 429, 500, 502, 503, 504] {
            assert!(
                matches!(
                    withdrawal_failure(protocol(status)),
                    CallOutcome::UncertainRetryable { code, .. } if code == "transport-uncertain"
                ),
                "{status}"
            );
            assert!(
                matches!(failure(protocol(status)), CallOutcome::Uncertain { .. }),
                "sending a request keeps its own rule: {status}"
            );
        }
        // A reply about something else is not repeated.
        assert!(matches!(
            withdrawal_failure(protocol(200)),
            CallOutcome::Uncertain { code } if code == "invalid-response"
        ));
    }
}
