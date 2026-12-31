// SPDX-License-Identifier: Apache-2.0
//! The trusted installation supplies a separate credential source for each
//! product and purpose. Process inputs never select these connections.

use registry_flow::{Error, Observation};
use registry_platform_httputil::client::{TokenError, TokenProvider};
use std::sync::Arc;

mod adapter;
mod binding;
mod clock;
mod components;
mod delivery;
pub mod evidence;
pub mod external;
mod function;
mod human;
mod owner;
mod register;
mod selection;
pub use owner::{NotificationInstallation, ProductOwner};

pub struct PermitInstallation {
    pub register_url: url::Url,
    pub office_url: url::Url,
    pub read_profile: String,
    pub issue_profile: String,
    pub producer_profile: String,
    pub producer_id: String,
    pub source: String,
    pub record_type: String,
    pub record_route: String,
    pub policy: registry_review_protocol::PolicyBinding,
    pub initiator_issuer: String,
    pub initiator_claim: String,
    pub read_token: Arc<dyn TokenProvider>,
    pub issue_token: Arc<dyn TokenProvider>,
    pub office_token: Arc<dyn TokenProvider>,
}

pub mod documents;
pub mod installation;
pub mod permit;

mod bootstrap;
pub use bootstrap::{catalogue, catalogue_target, run, run_with_prior, run_with_prior_diagnostic};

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

// An issuer that gave no answer, or that is restarting or overloaded, has
// refused nothing. Every other failure means that there is no authority.
fn no_token(error: TokenError) -> Error {
    match error {
        TokenError::Unavailable
        | TokenError::Transport { .. }
        | TokenError::Protocol {
            status: 408 | 429 | 500..=599,
        } => Error::Unavailable,
        _ => Error::Denied,
    }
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
    for status in [408, 429, 500, 502, 503, 504] {
        assert_eq!(
            no_token(TokenError::Protocol { status }),
            Error::Unavailable
        );
    }
    for status in [200, 400, 401, 403, 404] {
        assert_eq!(no_token(TokenError::Protocol { status }), Error::Denied);
    }
    assert_eq!(no_token(TokenError::ScopeNarrowed), Error::Denied);
    let code = OAuthErrorCode::InvalidClient;
    assert_eq!(no_token(TokenError::Refused { code }), Error::Denied);
}

// The worker cannot use a reference until the resolver yields its exact bytes.
fn unavailable_reference(_unresolved: registry_platform_config::SecretError) -> Error {
    Error::Unavailable
}

// A failed constructor invalidates the installation before any delivery is attempted.
fn incompatible_delivery(_rejected_binding: registry_flow_delivery::Failure) -> Error {
    Error::Incompatible
}

/// Only the v1alpha2 worker keeps an earlier request apart from one that never
/// left or found its receiver busy. For v1alpha1 both stay unknown.
fn known_to_format(v2: bool, observation: Observation) -> Observation {
    match observation {
        Observation::NotDispatched
        | Observation::Busy { .. }
        | Observation::Refused
        | Observation::RecipientIssuerUnknown
            if !v2 =>
        {
            Observation::Unknown
        }
        observation => observation,
    }
}

#[test]
fn a_request_of_the_v1alpha1_format_that_never_left_stays_unknown() {
    let busy = Observation::Busy {
        retry_after_seconds: None,
        limit: None,
    };
    for answer in [
        Observation::NotDispatched,
        busy,
        Observation::Refused,
        Observation::RecipientIssuerUnknown,
    ] {
        assert!(matches!(
            known_to_format(false, answer),
            Observation::Unknown
        ));
    }
    let answer = known_to_format(true, Observation::NotDispatched);
    assert!(matches!(answer, Observation::NotDispatched));
    let answer = known_to_format(false, Observation::Denied);
    assert!(matches!(answer, Observation::Denied));
}

// Owners handle any more precise evidence about dispatch or lookup first.
fn failed_attempt(error: Error) -> Observation {
    match error {
        Error::Denied | Error::Unauthenticated => Observation::Denied,
        Error::Unavailable => Observation::Unknown,
        Error::Malformed
        | Error::IdempotencyKeyInvalid
        | Error::Invalid
        | Error::PageRequired
        | Error::Missing
        | Error::Conflict
        | Error::CallContextInvalid
        | Error::PersonRequired
        | Error::PersonNotAllowed
        | Error::PersonActingFor
        | Error::PersonExternal
        | Error::ContextUsed
        | Error::Incompatible => Observation::Invalid,
    }
}
