// SPDX-License-Identifier: Apache-2.0
use registry_flow::{Binding, Database};
use registry_flow_core::{Operation, Plan, Process, Step};
use registry_platform_httputil::{client::TokenProvider, PeerPolicy};
use std::sync::Arc;
pub(crate) struct Context<'a, Endpoint = url::Url, Token = Arc<dyn TokenProvider>> {
    pub plan: &'a Plan,
    pub process: &'a Process,
    pub step: &'a Step,
    pub operation: &'a Operation,
    pub binding: &'a Binding,
    pub profile: String,
    pub endpoint: Endpoint,
    pub token: Token,
    pub peer: PeerPolicy,
    pub database: Option<&'a Database>,
    /// Only the current plan being proposed for activation.
    pub proposed: bool,
    pub resolver: Arc<registry_platform_config::SecretResolver>,
    pub connections: &'a std::collections::BTreeMap<String, Connection>,
}
#[derive(Clone)]
pub(crate) struct Connection {
    pub endpoint: url::Url,
    pub token: Arc<dyn TokenProvider>,
    pub profile: String,
    pub binding: Binding,
}
