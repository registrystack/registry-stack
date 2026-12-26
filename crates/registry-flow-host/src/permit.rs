// SPDX-License-Identifier: Apache-2.0
//! Bind checked calls to the installed register and review producer.
//! The host verifies the deployment revision, destination, audience and role
//! against its live registration before entering this adapter.

use crate::PermitInstallation;
use registry_breg_client::{BaseRegistryClient, BaseRegistryClientConfig};
use registry_casework_client::{CaseworkClient, CaseworkClientConfig};
use registry_flow::{Acceptance, Error, Invocation, Mode, Observation, Owner, Result};
use registry_platform_httputil::PeerPolicy;
use serde_json::Value;

#[cfg(test)]
mod tests;

pub struct PermitOwner {
    config: PermitInstallation,
    read: BaseRegistryClient,
    issue: BaseRegistryClient,
    office: CaseworkClient,
}

impl PermitOwner {
    pub fn install(config: PermitInstallation) -> Result<Self> {
        Self::install_with_peer_policy(config, PeerPolicy::RefuseDevelopmentPeer)
    }

    pub fn install_with_peer_policy(config: PermitInstallation, peer: PeerPolicy) -> Result<Self> {
        if [
            &config.read_profile,
            &config.issue_profile,
            &config.producer_profile,
            &config.producer_id,
            &config.source,
            &config.record_type,
            &config.record_route,
            &config.initiator_issuer,
            &config.initiator_claim,
        ]
        .iter()
        .any(|value| {
            value.trim().is_empty() || value.trim() != *value || value.chars().any(char::is_control)
        }) || config.read_profile == config.issue_profile
            || config.policy.check().is_err()
        {
            return Err(Error::Incompatible);
        }
        let register = |token| {
            BaseRegistryClient::new(
                BaseRegistryClientConfig::new(config.register_url.clone(), peer)
                    .with_token_provider(token)
                    .with_maximum_mutation_retries(0),
            )
            .map_err(|_| Error::Incompatible)
        };
        Ok(Self {
            read: register(config.read_token.clone())?,
            issue: register(config.issue_token.clone())?,
            office: CaseworkClient::new(
                CaseworkClientConfig::new(config.office_url.clone(), peer)
                    .with_maximum_mutation_retries(0),
            )
            .map_err(|_| Error::Incompatible)?,
            config,
        })
    }

    pub async fn prepare(&self, _request: &Invocation) -> Result<Option<Value>> {
        Err(Error::Incompatible)
    }
}

#[async_trait::async_trait]
impl Owner for PermitOwner {
    async fn permits(&self, _request: &Invocation) -> bool {
        false
    }

    async fn observe(
        &self,
        _request: &Invocation,
        _mode: Mode,
        _accepted: Option<&Acceptance>,
    ) -> Observation {
        Observation::Invalid
    }
}
