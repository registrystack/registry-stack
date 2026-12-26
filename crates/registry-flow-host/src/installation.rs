// SPDX-License-Identifier: Apache-2.0
//! Operator-owned provider exports, credentials and delivery routes. Only the
//! digest, logical destination and operation policy enter the execution plan.

use registry_flow::{Binding, Error, Kind, Result};
use registry_flow_core::{Activity, FlowProvider, Protection, PROVIDER_FORMAT};
use registry_platform_config as cfg;
use registry_platform_yaml::{BoundedU32, Digest, Expect, ExternalId, LocalId, Reader, Url};
use serde::Deserialize;
use std::collections::BTreeMap;

pub const ENVELOPE: cfg::RuntimeEnvelope = cfg::RuntimeEnvelope {
    api_version: "id.registrystack.org/formats/flow/installation/v1alpha1",
    kind: "FlowInstallation",
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Installation {
    pub secret_providers: cfg::SecretProvidersConfig,
    pub providers: BTreeMap<LocalId, Provider>,
    pub hooks: BTreeMap<LocalId, Hook>,
    pub permit: Option<Permit>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Provider {
    pub id: ExternalId,
    pub contract_ref: cfg::SecretReference,
    pub expected_digest: Digest,
    pub endpoint: Option<Url>,
    pub audience: Option<ExternalId>,
    #[serde(default)]
    pub operations: BTreeMap<LocalId, Grant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Grant {
    pub role: LocalId,
    pub profile: LocalId,
    pub token_ref: cfg::SecretReference,
    pub attempt_timeout_milliseconds: BoundedU32<1, 60000>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Hook {
    pub provider: LocalId,
    pub source: ExternalId,
    pub event_type: ExternalId,
    pub schema: ExternalId,
    pub replay_seconds: BoundedU32<1, 31536000>,
    pub object_type: LocalId,
    pub action_id: Option<LocalId>,
    pub hmac_sha256_key_ref: cfg::SecretReference,
    pub previous_hmac_sha256_key_ref: Option<cfg::SecretReference>,
    pub projection: BTreeMap<LocalId, ExternalId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Permit {
    pub producer_id: LocalId,
    pub source: LocalId,
    pub record_type: LocalId,
    pub record_route: LocalId,
    pub policy: registry_review_protocol::PolicyBinding,
    pub initiator_issuer: Url,
    pub initiator_claim: LocalId,
}

/// Verify the installed export before interpreting its operations. Approval
/// covers the original bytes, so formatting changes also require review.
pub fn decode_export(bytes: &[u8], identity: &str, digest: &str) -> Result<FlowProvider> {
    if cfg::sha256_uri(bytes) != digest {
        return Err(Error::Incompatible);
    }
    let export = Reader::new("provider.json")
        .with_hook(&mut cfg::AuthoredExpressions)
        .decode::<FlowProvider>(bytes, &Expect::one(&PROVIDER_FORMAT))
        .map_err(|_| Error::Invalid)?
        .value;
    if export.provider != identity || export.version.is_empty() {
        return Err(Error::Incompatible);
    }
    Ok(export)
}

impl Installation {
    pub fn binding(&self, operation: &str, installed_bytes: &[u8]) -> Result<Binding> {
        let (alias, name) = operation.split_once('.').ok_or(Error::Invalid)?;
        let provider = self
            .providers
            .get(&LocalId::new(alias).map_err(|_| Error::Invalid)?)
            .ok_or(Error::Incompatible)?;
        let export = decode_export(
            installed_bytes,
            provider.id.as_str(),
            provider.expected_digest.as_str(),
        )?;
        provider.binding(name, &export)
    }
}

impl Provider {
    pub(crate) fn binding(&self, name: &str, export: &FlowProvider) -> Result<Binding> {
        let grant = self
            .operations
            .get(&LocalId::new(name).map_err(|_| Error::Invalid)?)
            .ok_or(Error::Denied)?;
        let variants = export.operations.get(name).ok_or(Error::Incompatible)?;
        let operation = variants.first().ok_or(Error::Incompatible)?;
        // A single installed operation may expose several selections. The
        // engine's retry policy must be safe for every one of them.
        let recovery = &operation.recovery;
        if variants.iter().skip(1).any(|other| {
            other.activity != operation.activity
                || other.exclusive_key != operation.exclusive_key
                || other.enforces_expiry != operation.enforces_expiry
                || other.recovery.method != recovery.method
                || other.recovery.protection != recovery.protection
                || other.recovery.maximum_attempts != recovery.maximum_attempts
                || other.recovery.retry_delay_seconds != recovery.retry_delay_seconds
                || other.recovery.window_seconds != recovery.window_seconds
                || other.recovery.evidence_seconds != recovery.evidence_seconds
        }) {
            return Err(Error::Incompatible);
        }
        let kind = match operation.activity {
            Activity::ReadRecord => Kind::Read,
            Activity::RequestDecision => Kind::Review,
            Activity::AskAnOffice => Kind::Answer,
            Activity::RunRegistryAction if operation.exclusive_key.is_some() => Kind::Exclusive,
            Activity::SendMessage | Activity::NotifyASystem => Kind::Notification,
            _ => Kind::Other,
        };
        Ok(Binding {
            destination: self.id.to_string(),
            audience: self
                .audience
                .as_ref()
                .ok_or(Error::Incompatible)?
                .to_string(),
            role: grant.role.to_string(),
            kind,
            owner_expiry: operation.enforces_expiry,
            maximum_attempts: i16::try_from(recovery.maximum_attempts.get())
                .map_err(|_| Error::Invalid)?,
            retry_delay_seconds: i64::from(recovery.retry_delay_seconds.get()),
            attempt_timeout_milliseconds: u64::from(grant.attempt_timeout_milliseconds.get()),
            recovery_seconds: i64::from(recovery.window_seconds.get()),
            receipt_seconds: i64::from(recovery.evidence_seconds.get()),
            business_uniqueness: recovery.protection == Protection::BusinessKey,
        })
    }
}
