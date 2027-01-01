// SPDX-License-Identifier: Apache-2.0
//! The trusted installation supplies a separate credential source for each
//! product and purpose. Process inputs never select these connections.

use registry_flow::{Error, Invocation, Observation};
use registry_platform_httputil::client::TokenError;
use std::{cell::Cell, future::Future};

mod adapter;
mod binding;
mod caller;
mod clock;
mod components;
mod delivery;
pub mod evidence;
pub mod external;
mod function;
mod human;
mod owner;
#[cfg(test)]
mod proxy_tests;
mod register;
mod selection;
pub use owner::ProductOwner;

pub mod installation;

mod bootstrap;
pub use bootstrap::{
    catalogue, catalogue_target, catalogue_with_diagnostic, doctor, run, run_with_prior,
    run_with_prior_diagnostic, Report,
};

// Only a fully checked submission, receipt or result can serve as review evidence.
fn invalid_review(_failed_check: registry_review_protocol::ProtocolError) -> Error {
    Error::Invalid
}

// No selection failure proves authority. Keep missing and mismatched grants
// indistinguishable to callers.
fn no_register_grant(_unbound: registry_breg_client::BRegMetadataSelectionError) -> Error {
    Error::Denied
}

// Only local command construction uses this mapping. The owner handles
// exchange failures separately because a dispatched action may have taken effect.
fn invalid_action(_rejected_command: registry_breg_client::BRegActionError) -> Error {
    Error::Invalid
}

// Only an OAuth error code is a refusal of the issuer. An issuer that gave no
// answer has refused nothing, and any other answer can come from something in
// front of it. The other failures mean that there is no authority.
fn no_token(error: TokenError) -> Error {
    match error {
        TokenError::Unavailable | TokenError::Transport { .. } => Error::Unavailable,
        TokenError::Protocol { status } => foreign_answer(status),
        _ => Error::Denied,
    }
}

// The answer is not in the form of the owner, so something in front of it can
// have given it. The log says to which call it came. Of the answer itself it
// shows the status and nothing else.
fn foreign_answer(status: u16) -> Error {
    let call = CALL.try_with(Clone::clone).ok();
    let (connection, operation) = call
        .as_ref()
        .and_then(|call| call.operation.split_once('.'))
        .unzip();
    let run = call.as_ref().map(|call| call.run.as_str());
    tracing::warn!(status, connection, operation, run, "foreign answer");
    Error::Unavailable
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Call {
    operation: String,
    run: String,
}

tokio::task_local! {
    static CALL: Call;
    static SIGN_IN_REFUSED: Cell<bool>;
}

// Everything that this exchange logs belongs to this request.
async fn on_behalf<T>(request: &Invocation, exchange: impl std::future::Future<Output = T>) -> T {
    let call = Call {
        operation: request.operation.clone(),
        run: request.run.to_string(),
    };
    CALL.scope(call, exchange).await
}

// The owner answered 401, so this answer is about the sign-in of Flow and not
// about the request. The worker knows no such answer. The host asks again.
fn sign_in_refused(answer: Observation) -> Observation {
    // Nobody listens outside an exchange, as in the test of one owner.
    let _unheard = SIGN_IN_REFUSED.try_with(|refused| refused.set(true));
    answer
}

// The answer of one exchange, and whether it refuses the sign-in of Flow.
async fn judged(exchange: impl Future<Output = Observation>) -> (Observation, bool) {
    let exchange = async {
        let answer = exchange.await;
        let refusal = matches!(answer, Observation::Denied | Observation::Refused);
        (answer, refusal && SIGN_IN_REFUSED.with(Cell::get))
    };
    SIGN_IN_REFUSED.scope(Cell::new(false), exchange).await
}

#[tokio::test]
async fn a_logged_answer_names_the_call_it_came_to() {
    let request = adapter::tests::invocation(7, "licence-1");
    let call = on_behalf(&request, async { CALL.with(Clone::clone) }).await;
    assert_eq!(call.operation, request.operation);
    assert_eq!(call.run, request.run.to_string());
    assert!(CALL.try_with(Clone::clone).is_err());
}

#[test]
fn only_an_answer_of_the_token_issuer_is_a_refusal() {
    use registry_platform_httputil::client::{OAuthErrorCode, TransportKind};
    let connect = TransportKind::Connect;
    assert_eq!(no_token(TokenError::Unavailable), Error::Unavailable);
    assert_eq!(
        no_token(TokenError::Transport { kind: connect }),
        Error::Unavailable
    );
    for status in [200, 400, 401, 403, 404, 408, 429, 500, 502, 503, 504] {
        assert_eq!(
            no_token(TokenError::Protocol { status }),
            Error::Unavailable
        );
    }
    assert_eq!(no_token(TokenError::ScopeNarrowed), Error::Denied);
    let code = OAuthErrorCode::InvalidClient;
    assert_eq!(no_token(TokenError::Refused { code }), Error::Denied);
}

// The worker cannot use a reference until the resolver yields its exact bytes.
fn unavailable_reference(_unresolved: registry_platform_config::SecretError) -> Error {
    Error::Unavailable
}

// Owners handle any more precise evidence about dispatch or lookup first.
fn failed_attempt(error: Error) -> Observation {
    match error {
        Error::Denied => Observation::Denied,
        Error::Unauthenticated => sign_in_refused(Observation::Denied),
        Error::Unavailable | Error::NoToken => Observation::Unknown,
        Error::Malformed
        | Error::IdempotencyKeyInvalid
        | Error::Invalid
        | Error::PageRequired
        | Error::Missing
        | Error::Conflict
        | Error::Changed
        | Error::EndReached
        | Error::CallContextInvalid
        | Error::PersonRequired
        | Error::PersonNotAllowed
        | Error::PersonActingFor
        | Error::PersonExternal
        | Error::RoleRequired
        | Error::ContextUsed
        | Error::NothingToAsk(_)
        | Error::NothingToSend
        | Error::Incompatible
        | Error::HistoryUnsupported { .. } => Observation::Invalid,
    }
}
