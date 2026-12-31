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

mod action;
mod answers;
pub(crate) use answers::AnswerPin;
mod call;
pub(crate) use call::{ACTION, ASK, ATTENDANCE, CURRENT, ISSUE, READ, REVIEW};
mod creation;
mod limits;
mod plan;
pub(crate) use plan::check_plan;
mod register;
mod review;
mod round;
use call::Call;

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use {action::failure, register::breg_error, review::office_error};

pub struct PermitOwner {
    config: PermitInstallation,
    read: BaseRegistryClient,
    issue: BaseRegistryClient,
    office: CaseworkClient,
    answers: std::collections::BTreeMap<String, AnswerPin>,
}

pub(crate) fn profile_supports(read: &str, version: &str) -> bool {
    matches!(
        (read, version),
        ("permit_review", "1") | (call::ATTENDANCE, "2")
    )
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
            || !profile_supports(&config.read_profile, config.policy.version.as_str())
        {
            return Err(Error::Incompatible);
        }
        let register = |token| {
            BaseRegistryClient::new(
                BaseRegistryClientConfig::new(config.register_url.clone(), peer)
                    .with_token_provider(token)
                    .with_maximum_mutation_retries(0),
            )
            .map_err(|_invalid_register_connection| Error::Incompatible)
        };
        Ok(Self {
            read: register(config.read_token.clone())?,
            issue: register(config.issue_token.clone())?,
            office: CaseworkClient::new(
                CaseworkClientConfig::new(config.office_url.clone(), peer)
                    .with_maximum_mutation_retries(0),
            )
            .map_err(|_invalid_casework_connection| Error::Incompatible)?,
            answers: Default::default(),
            config,
        })
    }

    pub async fn prepare(&self, request: &Invocation) -> Result<Option<Value>> {
        match self.call(request)? {
            Call::Read(_) => Ok(None),
            Call::Ask(fields) => {
                self.question(request, &fields)?;
                Ok(None)
            }
            Call::Review(input) => {
                self.review_submission(request, &input)?;
                Ok(None)
            }
            Call::Issue(input) => self.prepare_action(request, &input).await.map(Some),
        }
    }

    async fn attempt(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Result<Observation> {
        if mode == Mode::ResumeUpload {
            return Err(Error::Invalid);
        }
        match self.call(request)? {
            Call::Read(input) if accepted.is_none() && mode != Mode::Close => {
                self.load(request, &input).await
            }
            Call::Review(input) => {
                self.observe_office(
                    request,
                    self.review_submission(request, &input)?,
                    mode,
                    accepted,
                )
                .await
            }
            Call::Ask(fields) => {
                self.observe_office(request, self.question(request, &fields)?, mode, accepted)
                    .await
            }
            Call::Issue(input) if accepted.is_none() && mode != Mode::Close => {
                self.observe_action(request, &input, mode).await
            }
            _ => Err(Error::Invalid),
        }
    }
}

#[async_trait::async_trait]
impl Owner for PermitOwner {
    async fn permits(&self, request: &Invocation) -> bool {
        self.access(request).await.is_ok()
    }

    async fn access(&self, request: &Invocation) -> Result<()> {
        match self.call(request)? {
            Call::Read(_) => self.check_read().await,
            Call::Ask(fields) => {
                self.question(request, &fields)?;
                self.check_policy(request).await
            }
            Call::Review(input) => {
                self.review_submission(request, &input)?;
                self.check_policy(request).await
            }
            Call::Issue(input) => {
                self.command(request, &input)?;
                self.action_binding().await.map(|_| ())
            }
        }
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        match self.attempt(request, mode, accepted).await {
            Ok(observation) => observation,
            Err(Error::Unavailable) if mode == Mode::Lookup => Observation::Pending,
            Err(error) => crate::failed_attempt(error),
        }
    }
}
