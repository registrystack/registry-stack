// SPDX-License-Identifier: Apache-2.0
//! The trusted installation supplies a separate credential source for each
//! product and purpose. Process inputs never select these connections.

use registry_flow::{Error, Observation};
use registry_platform_httputil::client::TokenProvider;
use std::sync::Arc;

mod adapter;
mod binding;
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

// The worker cannot use a reference until the resolver yields its exact bytes.
fn unavailable_reference(_unresolved: registry_platform_config::SecretError) -> Error {
    Error::Unavailable
}

// A failed constructor invalidates the installation before any delivery is attempted.
fn incompatible_delivery(_rejected_binding: registry_flow_delivery::Failure) -> Error {
    Error::Incompatible
}

// Owners handle any more precise evidence about dispatch or lookup first.
fn failed_attempt(error: Error) -> Observation {
    match error {
        Error::Denied | Error::Unauthenticated => Observation::Denied,
        Error::Unavailable => Observation::Unknown,
        Error::Malformed
        | Error::IdempotencyKeyInvalid
        | Error::Invalid
        | Error::ReasonInvalid
        | Error::PageRequired
        | Error::Missing
        | Error::Conflict
        | Error::Incompatible
        | Error::OpenRuns => Observation::Invalid,
    }
}
