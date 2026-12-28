// SPDX-License-Identifier: Apache-2.0
//! Installed relying party. The checked operation selects a fixed question.
//! Only the Evidence client can turn a signed response into a finding.
use crate::binding::Context;
use chrono::{DateTime, Utc};
use registry_evidence_client::{
    AssuranceProfile, EvidenceClient, EvidenceClientConfig, EvidenceClientError, PeerPolicy,
};
use registry_flow::{Acceptance, Binding, Error, Invocation, Mode, Observation, Owner, Result};
use registry_flow_core::{
    evidence::{self, Evidence, StatusPolicy},
    target::Handler,
    Activity, Operation,
};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict_within, ParseLimits};
use registry_platform_config::{sha256_uri, SecretReference};
use registry_platform_yaml::{BoundedU32, Digest, ExternalId, LocalId, UniqueList};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

mod assertion;
mod source;
use source::{Identity, Source};

#[cfg(test)]
mod tests;

/// Independent operator approval. Neither service discovery nor the process
/// can replace the key set, selector mapping or question revision.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "EvidenceConfig")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Config {
    provider: ExternalId,
    access_profile: LocalId,
    selection: Evidence,
    read: source::Read,
    question: ExternalId,
    question_digest: Digest,
    owner: ExternalId,
    evidence_type: ExternalId,
    concept: ExternalId,
    subject_role: ExternalId,
    selector_profile: ExternalId,
    assurance_profile: AssuranceProfile,
    maximum_lifetime_seconds: BoundedU32<1, 315360000>,
    freshness_seconds: BoundedU32<1, 31536000>,
    jwks_ref: SecretReference,
    jwks_digest: Digest,
    revoked_key_ids: UniqueList<ExternalId>,
}

fn digest(value: &impl Serialize) -> Result<String> {
    let bytes = canonicalize_json(&serde_json::to_value(value)?).map_err(|_| Error::Invalid)?;
    Ok(sha256_uri(&bytes))
}

/// Catalogue and activation must agree. An unknown credential status cannot
/// satisfy a requirement to check status. A source JWS has no status list.
pub fn check_contract(config: &Config, op: &Operation, provider: &str) -> Result<()> {
    evidence::check(op, true).map_err(|_| Error::Incompatible)?;
    if config.provider.as_str() != provider
        || op.evidence.as_ref() != Some(&config.selection)
        || !config.read.valid(&config.selection)
        || op.activity != Activity::CheckEvidence
        || config.selection.status_policy != StatusPolicy::NotChecked
    {
        return Err(Error::Incompatible);
    }
    Ok(())
}

pub fn target(config: &Config, op: &Operation, provider: &str) -> Result<Handler> {
    check_contract(config, op, provider)?;
    Ok(Handler::Independent)
}

/// Scope for the supported assertion request. No fallback operator grants.
pub fn scopes(op: &Operation) -> &'static [&'static str] {
    match op.activity {
        Activity::CheckEvidence => &["evidence:invoke"],
        _ => &[],
    }
}

pub fn pin(config: &Config) -> Result<String> {
    digest(config)
}

pub(crate) fn install(config: &Config, ctx: Context<'_>) -> Result<Arc<dyn Owner>> {
    check_contract(config, ctx.operation, &ctx.binding.destination)?;
    if ctx.plan.capability_version.is_none()
        || ctx.plan.composition.is_none()
        || ctx.step.settings != ctx.operation.settings
        || ctx.profile != config.access_profile.as_str()
        || ctx.binding.kind != registry_flow::Kind::Read
        || ctx.binding.owner_expiry
        || ctx.binding.business_uniqueness
        || ctx.peer == PeerPolicy::RefuseDevelopmentPeer
            && (ctx.endpoint.scheme() != "https"
                || config.assurance_profile == AssuranceProfile::Local)
    {
        return Err(Error::Incompatible);
    }
    let source = Source::resolve(config, ctx.plan, ctx.process, ctx.step)?;
    let document = ctx
        .resolver
        .resolve_public_document_reference(&config.jwks_ref)
        .map_err(|_| Error::Unavailable)?;
    let bytes = document.expose_secret();
    if sha256_uri(bytes) != config.jwks_digest.as_str() {
        return Err(Error::Incompatible);
    }
    let keys = serde_json::from_value(
        parse_json_strict_within(
            bytes,
            ParseLimits {
                memory: 1024 * 1024,
                depth: 16,
            },
        )
        .map_err(|_| Error::Incompatible)?,
    )
    .map_err(|_| Error::Incompatible)?;
    let timeout = Duration::from_millis(ctx.binding.attempt_timeout_milliseconds);
    let client = EvidenceClient::new(
        EvidenceClientConfig::new(
            ctx.endpoint,
            ctx.token,
            keys,
            config
                .revoked_key_ids
                .iter()
                .map(ToString::to_string)
                .collect(),
            ctx.peer,
        )
        .with_attempt_timeout(timeout)
        .with_connect_timeout(timeout),
    )
    .map_err(|_| Error::Incompatible)?;
    Ok(Arc::new(RelyingParty {
        config: config.clone(),
        pin: pin(config)?,
        client,
        source,
        binding: ctx.binding.clone(),
        process: ctx.process.id.clone(),
        step: ctx.step.id.clone(),
        operation: ctx.step.reference.clone(),
    }))
}

struct RelyingParty {
    config: Config,
    pin: String,
    client: EvidenceClient,
    source: Source,
    binding: Binding,
    process: String,
    step: String,
    operation: String,
}

impl RelyingParty {
    /// ProductOwner checks the approved binding revision before delegation.
    /// The worker derives the request key once using the original occurrence.
    fn context(&self, r: &Invocation) -> Result<(Identity, Value)> {
        if r.run.is_nil()
            || r.operation != self.operation
            || r.step != self.step
            || r.protected["process"] != self.process
            || r.protected["procedure"] != self.process
            || r.protected["step"] != self.step
            || r.audience != self.binding.audience
            || r.destination != self.binding.destination
            || r.service_role != self.binding.role
            || Digest::new(&r.operation_key).is_err()
            || Digest::new(&r.binding_revision).is_err()
            || r.deadline_seconds.is_some()
            || r.call
                != json!({"step":self.step,"operation":self.operation,
                "evidence":self.config.selection.profile,"values":{}})
        {
            return Err(Error::Denied);
        }
        let identity = self.source.identity(&self.config, r)?;
        let request = digest(&json!([
            "evidence/1",
            self.pin,
            r.binding_revision,
            r.operation_key,
            r.protected["occurrence"],
            r.call,
            identity.origin_key,
            identity.filing
        ]))?;
        let prepared = json!({"requestDigest":request});
        if r.protected.get("prepared").is_some_and(|p| p != &prepared) {
            return Err(Error::Denied);
        }
        Ok((identity, prepared))
    }
}

#[async_trait::async_trait]
impl Owner for RelyingParty {
    fn access_profile(&self, operation: &str) -> Option<&str> {
        (operation == self.operation).then_some(self.config.access_profile.as_str())
    }

    async fn preflight(&self) -> Result<()> {
        self.live().await.map(|_| ())
    }

    async fn access(&self, r: &Invocation) -> Result<()> {
        self.context(r)?;
        self.preflight().await
    }

    async fn permits(&self, r: &Invocation) -> bool {
        self.access(r).await.is_ok()
    }

    async fn prepare(&self, r: &Invocation) -> Result<Option<Value>> {
        self.context(r).map(|(_, prepared)| Some(prepared))
    }

    async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        if accepted.is_some() || r.protected.get("prepared").is_none() {
            return Observation::Invalid;
        }
        match mode {
            Mode::Dispatch => {}
            // There is no durable answer receipt for a synchronous read.
            // A crash cannot prove absence. Only the worker may decide whether
            // this unchanged invocation has budget for another dispatch.
            Mode::Lookup => {
                return match self.context(r) {
                    Ok(_) => Observation::Unknown,
                    Err(Error::Denied) => Observation::Denied,
                    Err(_) => Observation::Invalid,
                }
            }
            Mode::Close | Mode::ResumeUpload => return Observation::Invalid,
        }
        match self.assertion(r).await {
            Ok(observed) => observed,
            Err(Error::Denied | Error::Unauthenticated) => Observation::Denied,
            Err(Error::Unavailable) => Observation::Unknown,
            Err(_) => Observation::Invalid,
        }
    }
}

/// Apply only to the worker-selected protected receipt immediately before a
/// dependent action or while resuming a wait. Failure requires a fresh check.
/// The clock never promotes an inconclusive finding to a verified answer.
pub fn require_fresh(prior: &Value, filing_digest: &str, now: DateTime<Utc>) -> Result<()> {
    let out = &prior["output"];
    let proof = &prior["evidence"];
    let verified: DateTime<Utc> = serde_json::from_value(out["verifiedAt"].clone())?;
    let until: DateTime<Utc> = serde_json::from_value(out["usableUntil"].clone())?;
    if proof["key"] != prior["operationKey"]
        || [
            "key",
            "assertionDigest",
            "requestDigest",
            "profileDigest",
            "questionDigest",
        ]
        .iter()
        .any(|name| {
            proof[*name]
                .as_str()
                .is_none_or(|v| Digest::new(v).is_err())
        })
        || out.as_object().is_none_or(|values| values.len() != 4)
        || out["status"] != "verified"
        || !out["answer"].is_boolean()
        || proof["filingDigest"] != filing_digest
        || proof["resultDigest"] != digest(out)?
        || Digest::new(filing_digest).is_err()
        || verified > now
        || now >= until
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
