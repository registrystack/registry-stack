// SPDX-License-Identifier: Apache-2.0
//! Installed relying party. The checked operation selects a fixed question.
//! Only the Evidence client can turn a signed response into a finding.
use crate::binding::Context;
use chrono::{DateTime, Utc};
use registry_evidence_client::{
    AssuranceProfile, EvidenceClient, EvidenceClientConfig, EvidenceClientError, JwksDocument,
    PeerPolicy,
};
use registry_flow::{Acceptance, Binding, Error, Invocation, Mode, Observation, Owner, Result};
use registry_flow_core::{
    evidence::{self, Evidence, StatusPolicy},
    target::Handler,
    Activity, Operation,
};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict_within, ParseLimits};
use registry_platform_config::{sha256_uri, SecretReference, SecretResolver};
use registry_platform_yaml::{BoundedU32, Digest, ExternalId, LocalId, UniqueList};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

mod assertion;
mod dependencies;
mod operations;
mod source;
pub(crate) use dependencies::unsent;
use source::{Identity, Source};

#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
pub(crate) use {assertion::failure, operations::operation_failure, tests::installation_fixture};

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
    #[serde(rename = "subjectSelectorProfile")]
    selector_profile: ExternalId,
    assurance_profile: AssuranceProfile,
    maximum_lifetime_seconds: BoundedU32<1, 315360000>,
    freshness_seconds: BoundedU32<1, 31536000>,
    pub(crate) jwks_ref: SecretReference,
    jwks_digest: Digest,
    revoked_key_ids: UniqueList<ExternalId>,
    /// Revoked by the active installation after an earlier run was admitted.
    /// The approved profile of that run keeps its digest.
    #[serde(skip)]
    revoked_since: BTreeSet<String>,
    /// The key set that the active installation pins for the same operation
    /// of the same issuer. An earlier run also trusts these keys.
    #[serde(skip)]
    active_keys: Option<(SecretReference, Digest)>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    operations: Option<operations::Profile>,
}

pub(crate) fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn digest(value: &impl Serialize) -> Result<String> {
    let bytes = canonicalize_json(&serde_json::to_value(value)?)
        .map_err(|_noncanonical_evidence| Error::Invalid)?;
    Ok(sha256_uri(&bytes))
}

/// Catalogue and activation must agree. An unknown credential status cannot
/// satisfy a requirement to check status. A source JWS has no status list.
pub fn check_contract(config: &Config, op: &Operation, provider: &str) -> Result<()> {
    check_structure(config, op, provider)?;
    if config.expired() {
        return Err(Error::Incompatible);
    }
    Ok(())
}

impl Config {
    /// Every key that this installation refuses to trust.
    pub(crate) fn revoked_keys(&self) -> BTreeSet<String> {
        self.revoked_key_ids
            .iter()
            .map(ToString::to_string)
            .chain(self.revoked_since.iter().cloned())
            .collect()
    }

    pub(crate) fn revoke(&mut self, keys: &BTreeSet<String>) {
        self.revoked_since.extend(keys.iter().cloned());
    }

    /// An issuer changes its signing key while earlier runs are open. The
    /// caller has compared the service and the operation.
    pub(crate) fn follow(&mut self, active: &Self) {
        if self.provider == active.provider
            && self.selection.issuer == active.selection.issuer
            && self.selection.audience == active.selection.audience
        {
            self.active_keys = Some((active.jwks_ref.clone(), active.jwks_digest.clone()));
        }
    }

    /// The activation is refused because this key ID stands for two keys.
    pub(crate) fn ambiguous_key(&self, resolver: &SecretResolver) -> Option<String> {
        let (own, later) = key_sets(self, resolver).ok()?;
        ambiguous(&own, &later).map(ToOwned::to_owned)
    }

    #[cfg(test)]
    pub(crate) fn active_key_set(&self) -> Option<&str> {
        self.active_keys.as_ref().map(|(_, digest)| digest.as_str())
    }

    pub(crate) fn local_assurance(&self) -> bool {
        self.assurance_profile == AssuranceProfile::Local
    }

    fn expired(&self) -> bool {
        self.operations
            .as_ref()
            .is_some_and(|p| p.preflight().is_err())
    }
}

fn check_structure(config: &Config, op: &Operation, provider: &str) -> Result<()> {
    evidence::check(op, true).map_err(|_invalid_evidence_contract| Error::Incompatible)?;
    if config.provider.as_str() != provider
        || op.evidence.as_ref() != Some(&config.selection)
        || !config.read.valid(&config.selection)
    {
        return Err(Error::Incompatible);
    }
    match &config.operations {
        Some(operations) => operations.check(config, op),
        None if op.activity == Activity::CheckEvidence
            && config.selection.status_policy == StatusPolicy::NotChecked =>
        {
            Ok(())
        }
        _ => Err(Error::Incompatible),
    }
}

pub fn target(config: &Config, op: &Operation, provider: &str, prior: bool) -> Result<Handler> {
    if prior {
        // Compare the original contract even when its private owner can no
        // longer be called. Installation binds an inert handler in that case.
        check_structure(config, op, provider)?;
    } else {
        check_contract(config, op, provider)?;
    }
    Ok(Handler::Independent)
}

/// Required product grants. The participant always has a separate identity.
pub fn scopes(op: &Operation) -> &'static [&'static str] {
    match op.activity {
        Activity::CheckEvidence => &["evidence:invoke"],
        Activity::RequestPresentation
        | Activity::OfferCredential
        | Activity::CheckCredentialStatus => &["evidence:operate"],
        _ => &[],
    }
}

pub fn pin(config: &Config) -> Result<String> {
    digest(config)
}

/// One pinned key set. Its content must match the approved digest.
fn key_set(
    resolver: &SecretResolver,
    reference: &SecretReference,
    digest: &Digest,
) -> Result<JwksDocument> {
    let document = resolver
        .resolve_public_document_reference(reference)
        .map_err(crate::unavailable_reference)?;
    let bytes = document.expose_secret();
    if sha256_uri(bytes) != digest.as_str() {
        return Err(Error::Incompatible);
    }
    serde_json::from_value(
        parse_json_strict_within(
            bytes,
            ParseLimits {
                memory: 1024 * 1024,
                depth: 16,
            },
        )
        .map_err(|_invalid_jwks_json| Error::Incompatible)?,
    )
    .map_err(|_invalid_key_set| Error::Incompatible)
}

/// The keys of a run, and the other ones that the active installation pins for
/// an earlier run.
fn key_sets(config: &Config, resolver: &SecretResolver) -> Result<(JwksDocument, Vec<Value>)> {
    let own = key_set(resolver, &config.jwks_ref, &config.jwks_digest)?;
    let Some((reference, digest)) = &config.active_keys else {
        return Ok((own, Vec::new()));
    };
    let mut later = key_set(resolver, reference, digest)?.keys;
    later.retain(|key| !own.keys.iter().any(|known| same_key(known, key)));
    Ok((own, later))
}

fn same_key(one: &Value, other: &Value) -> bool {
    ["kid", "kty", "crv", "x", "y"]
        .iter()
        .all(|member| one[*member] == other[*member])
}

/// One ID must never stand for two keys, not even a revoked one.
fn ambiguous<'a>(own: &JwksDocument, later: &'a [Value]) -> Option<&'a str> {
    later
        .iter()
        .filter_map(|key| key["kid"].as_str())
        .find(|id| own.keys.iter().any(|known| known["kid"] == *id))
}

pub(crate) fn install(config: &Config, ctx: Context<'_>, prior: bool) -> Result<Arc<dyn Owner>> {
    check_structure(config, ctx.operation, &ctx.binding.destination)?;
    let wallet = matches!(
        ctx.operation.activity,
        Activity::OfferCredential | Activity::RequestPresentation
    );
    let kind = if wallet {
        registry_flow::Kind::Other
    } else {
        registry_flow::Kind::Read
    };
    if ctx.plan.capability_version.is_none()
        || ctx.plan.composition.is_none()
        || ctx.step.settings != ctx.operation.settings
        || ctx.profile != config.access_profile.as_str()
        || ctx.binding.kind != kind
        || ctx.binding.owner_expiry
        || ctx.binding.business_uniqueness != wallet
        || ctx.peer == PeerPolicy::RefuseDevelopmentPeer
            && (ctx.endpoint.scheme() != "https" || config.local_assurance())
    {
        return Err(Error::Incompatible);
    }
    let source = Source::resolve(config, ctx.plan, ctx.process, ctx.step)?;
    if config.expired() {
        // Keep the old operation addressable without loading retired keys,
        // substituting a generation or granting another owner call.
        if prior {
            return Ok(Arc::new(operations::Expired));
        }
        return Err(Error::Incompatible);
    }
    let (mut keys, mut later) = key_sets(config, &ctx.resolver)?;
    if ambiguous(&keys, &later).is_some() {
        return Err(Error::Incompatible);
    }
    let mut revoked = config.revoked_keys();
    later.retain(|key| !key["kid"].as_str().is_some_and(|id| revoked.contains(id)));
    keys.keys.extend(later);
    // A key outside the pinned set is never trusted, so the client's bounded
    // list only needs the later revocations that concern this set.
    revoked.retain(|id| {
        config.revoked_key_ids.iter().any(|own| own.as_str() == id)
            || keys.keys.iter().any(|key| key["kid"] == id.as_str())
    });
    let timeout = Duration::from_millis(ctx.binding.attempt_timeout_milliseconds);
    let client = EvidenceClient::new(
        EvidenceClientConfig::new(
            ctx.endpoint,
            ctx.token,
            keys,
            revoked.into_iter().collect(),
            ctx.peer,
        )
        .with_attempt_timeout(timeout)
        .with_connect_timeout(timeout),
    )
    .map_err(|_invalid_evidence_connection| Error::Incompatible)?;
    Ok(Arc::new(RelyingParty {
        prior,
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
    prior: bool,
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
        let request = dependencies::request_digest(
            &self.pin,
            &r.binding_revision,
            &r.operation_key,
            &r.protected["occurrence"],
            &r.call,
            &identity.origin_key,
            &identity.filing,
        )?;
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
        match &self.config.operations {
            // A prior horizon can pass during startup. Every actual access
            // and observation still enforces the original exclusive bound.
            Some(_) if self.prior => Ok(()),
            Some(profile) => profile.preflight(),
            None => self.live().await.map(|_| ()),
        }
    }

    async fn access(&self, r: &Invocation) -> Result<()> {
        let (identity, _) = self.context(r)?;
        match &self.config.operations {
            Some(profile) => profile.access(self, r, &identity).await,
            None => self.preflight().await,
        }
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
        if r.protected.get("prepared").is_none() {
            return Observation::Invalid;
        }
        if let Some(profile) = &self.config.operations {
            return observation(profile.observe(self, r, mode, accepted).await);
        }
        if accepted.is_some() {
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
                    Err(_invalid_protected_context) => Observation::Invalid,
                }
            }
            Mode::Close | Mode::ResumeUpload => return Observation::Invalid,
        }
        observation(self.assertion(r).await)
    }
}

fn observation(result: Result<Observation>) -> Observation {
    match result {
        Ok(observed) => observed,
        Err(error) => crate::failed_attempt(error),
    }
}

/// Apply only to the worker-selected protected receipt immediately before a
/// dependent action or while resuming a wait. Failure requires a fresh check.
/// The clock never promotes an inconclusive finding to a verified answer.
pub fn require_fresh(prior: &Value, filing_digest: &str, now: DateTime<Utc>) -> Result<()> {
    let out = &prior["output"];
    if out.as_object().is_none_or(|values| values.len() != 4)
        || out["status"] != "verified"
        || !out["answer"].is_boolean()
    {
        return Err(Error::Invalid);
    }
    fresh(prior, filing_digest, now, out)
}

/// Require an authoritative, still-current status on the selected protected
/// reference. Unchecked, suspended and revoked never authorize an action.
pub fn require_current(prior: &Value, filing_digest: &str, now: DateTime<Utc>) -> Result<()> {
    if prior["output"] != json!({"status":"current"}) {
        return Err(Error::Invalid);
    }
    fresh(prior, filing_digest, now, &prior["evidence"])
}

// A status check exposes only its decision. Its validity interval stays
// in the protected receipt and must be bound to the same decision.
fn result_digest(output: &Value, proof: &Value) -> Result<String> {
    if matches!(
        output["status"].as_str(),
        Some("current" | "suspended" | "revoked")
    ) {
        digest(&json!([output, proof["verifiedAt"], proof["usableUntil"]]))
    } else {
        digest(output)
    }
}

fn fresh(prior: &Value, filing_digest: &str, now: DateTime<Utc>, times: &Value) -> Result<()> {
    let out = &prior["output"];
    let proof = &prior["evidence"];
    let verified: DateTime<Utc> = serde_json::from_value(times["verifiedAt"].clone())?;
    let until: DateTime<Utc> = serde_json::from_value(times["usableUntil"].clone())?;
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
        || proof["filingDigest"] != filing_digest
        || proof["resultDigest"] != result_digest(out, proof)?
        || Digest::new(filing_digest).is_err()
        || now >= until
    {
        return Err(Error::Invalid);
    }
    let operation = prior["operation"].as_str().unwrap_or_default();
    crate::clock::check_moment(operation, verified, now)
}
