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
pub use bootstrap::{catalogue, catalogue_target, run, run_with_prior};
