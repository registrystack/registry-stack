//! Strict verifier for the Evidence Version 1 flattened JWS profile and for
//! the SD-JWT VC profile that projects the same payload.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use registry_platform_crypto::jws::{parse_compact_jws, JwsError, JwsLimits};
use registry_platform_crypto::{parse_json_strict, verify, PublicJwk, SigningAlgorithm};
use registry_platform_sdjwt::{
    resolve_disclosures as resolve_rfc9901_disclosures, sd_hash, validate_key_binding_jwt,
    HolderConfirmation, KeyBindingPolicy, SdJwtLimits,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    contracts::evidence_contract_accepts,
    model::{
        validate_channel_shape, validate_subject_binding_shape, ChannelKind, ChannelShapeError,
        Evidence, FlattenedJws, HolderPublicKey, JwksDocument, SubjectBindingMode,
    },
    sdjwt_vc::{evidence_payload_from_claims, holder_jwk, holder_thumbprint},
    status_list::{
        CredentialStatusPolicy, StatusOutcome, StatusReference, StatusUnavailable, WhenUnavailable,
    },
    AssuranceProfile, EVIDENCE_JWS_CTY, EVIDENCE_JWS_TYP, EVIDENCE_SCHEMA_V1,
    EVIDENCE_SD_JWT_VC_TYP,
};

const MAX_JWS_BYTES: usize = 256 * 1024;
const MAX_PROTECTED_BYTES: usize = 8 * 1024;
const MAX_PAYLOAD_BYTES: usize = 128 * 1024;
pub(crate) const MAX_TRUSTED_KEYS: usize = 33;
/// One disclosure per Supported Value, bounded well above the largest
/// requirement a Version 1 bundle can declare.
const MAX_DISCLOSURES: usize = 64;
const MAX_DISCLOSURE_BYTES: usize = 8 * 1024;
const MINIMUM_SALT_BYTES: usize = 16;
/// The credential status claim a version 2 credential may carry in its
/// issuer-signed payload, and never as a disclosure.
const STATUS_CLAIM: &str = "status";
const MAXIMUM_SALT_BYTES: usize = 64;

/// Shortest maximum assertion lifetime a policy may state, per the
/// verification policy contract.
///
/// This bound and the bounds below it are the contract constraints on a policy
/// that fail open, so they are enforced here. A pattern,
/// length, or uniqueness violation elsewhere in a policy fails closed: the
/// payload is itself contract-checked, so an out-of-contract expectation is one
/// no conformant payload can match and verification refuses the response. A
/// lifetime or skew wider than the contract allows fails the other way, making
/// this verifier accept assertions a conformant relying party must refuse. The
/// failure-class vocabulary is frozen and has no class for an unusable policy,
/// so a forbidden bound is refused where a policy is read or built, never
/// reported as a verification outcome.
pub const MINIMUM_ASSERTION_LIFETIME_SECONDS: u64 = 1;
/// Longest maximum assertion lifetime a policy may state, per the same
/// contract.
pub const MAXIMUM_ASSERTION_LIFETIME_SECONDS: u64 = 315_360_000;
/// Largest clock skew tolerance a policy may state, per the same contract.
/// Omitting the tolerance means zero, which is always inside the bound.
pub const MAXIMUM_CLOCK_SKEW_SECONDS: u64 = 300;
/// Smallest list cardinality a policy may state.
pub const MINIMUM_EXPECTED_LIST_ITEMS: usize = 1;
/// Largest list cardinality a policy may state.
pub const MAXIMUM_EXPECTED_LIST_ITEMS: usize = 64;
/// Shortest accepted key-binding proof age a holder-bound policy may state,
/// per the holder-bound verification policy contract.
pub const MINIMUM_KEY_BINDING_AGE_SECONDS: u64 = 1;
/// Longest accepted key-binding proof age a holder-bound policy may state, per
/// the same contract.
///
/// It bounds how stale a proof of possession may be. It is not a replay
/// window: no state records that a proof was already accepted, so a proof
/// inside this interval is accepted as often as it is presented.
pub const MAXIMUM_KEY_BINDING_AGE_SECONDS: u64 = 300;

/// Shortest maximum credential age a policy may state, per the verification
/// policy contracts.
pub const MINIMUM_CREDENTIAL_AGE_SECONDS: u64 = 1;
/// Longest maximum credential age a policy may state, per the same contracts.
/// Ten years of 365 days; a presented credential can be long lived, unlike an
/// assertion.
pub const MAXIMUM_CREDENTIAL_AGE_SECONDS: u64 = 315_360_000;

/// A policy stating a bound the verification policy contract forbids.
///
/// This is a refusal to use the policy at all, not a verification outcome. Both
/// Variants carry the stated value, which is a relying party's own expectation
/// and never comes from a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PolicyBoundsError {
    #[error("maximumAssertionLifetimeSeconds must be {MINIMUM_ASSERTION_LIFETIME_SECONDS} to {MAXIMUM_ASSERTION_LIFETIME_SECONDS}")]
    AssertionLifetime(u64),
    #[error("clockSkewSeconds must be at most {MAXIMUM_CLOCK_SKEW_SECONDS}")]
    ClockSkew(u64),
    #[error("minimumItems must be {MINIMUM_EXPECTED_LIST_ITEMS} to {MAXIMUM_EXPECTED_LIST_ITEMS}")]
    MinimumItems(usize),
    #[error("maximumItems must be {MINIMUM_EXPECTED_LIST_ITEMS} to {MAXIMUM_EXPECTED_LIST_ITEMS}")]
    MaximumItems(usize),
    #[error("a Version 1 policy document pins an audience, which a holder-bound assertion does not carry")]
    HolderBound,
    #[error("maximumKeyBindingAgeSeconds must be {MINIMUM_KEY_BINDING_AGE_SECONDS} to {MAXIMUM_KEY_BINDING_AGE_SECONDS}")]
    KeyBindingAge(u64),
    #[error("maximumCredentialAgeSeconds must be {MINIMUM_CREDENTIAL_AGE_SECONDS} to {MAXIMUM_CREDENTIAL_AGE_SECONDS}")]
    CredentialAge(u64),
    #[error("acceptedChannels must name at least one channel, each once")]
    AcceptedChannels,
    #[error(
        "credentialStatus is a version 2 member; a version 1 policy states no credential status"
    )]
    CredentialStatusVersion,
    #[error(
        "credentialStatus.maximumListBytes must be 1 to {}",
        CredentialStatusPolicy::MAXIMUM_LIST_BYTES_LIMIT
    )]
    MaximumListBytes(u64),
}

/// The channels a policy accepts when it states none: `source` only, so a
/// consumer written before the channel member existed refuses an assertion
/// that a holder presented.
#[must_use]
pub fn default_accepted_channels() -> Vec<ChannelKind> {
    vec![ChannelKind::Source]
}

fn is_default_accepted_channels(channels: &[ChannelKind]) -> bool {
    channels == [ChannelKind::Source]
}

fn checked_accepted_channels(
    channels: Vec<ChannelKind>,
) -> Result<Vec<ChannelKind>, PolicyBoundsError> {
    let mut unique = channels.clone();
    unique.sort();
    unique.dedup();
    if channels.is_empty() || unique.len() != channels.len() {
        return Err(PolicyBoundsError::AcceptedChannels);
    }
    Ok(channels)
}

fn checked_credential_age(seconds: u64) -> Result<Duration, PolicyBoundsError> {
    if !(MINIMUM_CREDENTIAL_AGE_SECONDS..=MAXIMUM_CREDENTIAL_AGE_SECONDS).contains(&seconds) {
        return Err(PolicyBoundsError::CredentialAge(seconds));
    }
    Ok(Duration::from_secs(seconds))
}

fn read_credential_age_seconds<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let seconds = u64::deserialize(deserializer)?;
    checked_credential_age(seconds).map_err(serde::de::Error::custom)?;
    Ok(Some(seconds))
}

fn checked_assertion_lifetime(seconds: u64) -> Result<Duration, PolicyBoundsError> {
    if !(MINIMUM_ASSERTION_LIFETIME_SECONDS..=MAXIMUM_ASSERTION_LIFETIME_SECONDS).contains(&seconds)
    {
        return Err(PolicyBoundsError::AssertionLifetime(seconds));
    }
    Ok(Duration::from_secs(seconds))
}

fn checked_credential_status(
    document: CredentialStatusDocument,
) -> Result<CredentialStatusPolicy, PolicyBoundsError> {
    CredentialStatusPolicy::new(document.when_unavailable, document.maximum_list_bytes)
        .map_err(|_| PolicyBoundsError::MaximumListBytes(document.maximum_list_bytes))
}

/// The credential status rule of one policy document: `None` for version 1,
/// which states none and refuses a credential that carries `status`, and the
/// stated or default rule for version 2.
fn credential_status_of(
    version_2: bool,
    document: Option<CredentialStatusDocument>,
) -> Result<Option<CredentialStatusPolicy>, PolicyBoundsError> {
    match (version_2, document) {
        (false, None) => Ok(None),
        (false, Some(_)) => Err(PolicyBoundsError::CredentialStatusVersion),
        (true, document) => checked_credential_status(document.unwrap_or_default()).map(Some),
    }
}

fn read_maximum_list_bytes<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let bytes = u64::deserialize(deserializer)?;
    checked_credential_status(CredentialStatusDocument {
        when_unavailable: WhenUnavailable::Refuse,
        maximum_list_bytes: bytes,
    })
    .map_err(serde::de::Error::custom)?;
    Ok(bytes)
}

fn default_maximum_list_bytes() -> u64 {
    CredentialStatusPolicy::DEFAULT_MAXIMUM_LIST_BYTES
}

/// The `credentialStatus` member of a version 2 policy document, as written.
/// Omitting the member, or either of its members, applies the defaults:
/// refuse an unavailable status, and read at most 1 MiB of list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialStatusDocument {
    #[serde(default)]
    pub when_unavailable: WhenUnavailable,
    #[serde(
        default = "default_maximum_list_bytes",
        deserialize_with = "read_maximum_list_bytes"
    )]
    pub maximum_list_bytes: u64,
}

impl Default for CredentialStatusDocument {
    fn default() -> Self {
        Self {
            when_unavailable: WhenUnavailable::Refuse,
            maximum_list_bytes: CredentialStatusPolicy::DEFAULT_MAXIMUM_LIST_BYTES,
        }
    }
}

fn checked_clock_skew(seconds: u64) -> Result<Duration, PolicyBoundsError> {
    if seconds > MAXIMUM_CLOCK_SKEW_SECONDS {
        return Err(PolicyBoundsError::ClockSkew(seconds));
    }
    Ok(Duration::from_secs(seconds))
}

fn checked_key_binding_age(seconds: u64) -> Result<Duration, PolicyBoundsError> {
    if !(MINIMUM_KEY_BINDING_AGE_SECONDS..=MAXIMUM_KEY_BINDING_AGE_SECONDS).contains(&seconds) {
        return Err(PolicyBoundsError::KeyBindingAge(seconds));
    }
    Ok(Duration::from_secs(seconds))
}

fn checked_minimum_items(items: usize) -> Result<usize, PolicyBoundsError> {
    if !(MINIMUM_EXPECTED_LIST_ITEMS..=MAXIMUM_EXPECTED_LIST_ITEMS).contains(&items) {
        return Err(PolicyBoundsError::MinimumItems(items));
    }
    Ok(items)
}

fn checked_maximum_items(items: usize) -> Result<usize, PolicyBoundsError> {
    if !(MINIMUM_EXPECTED_LIST_ITEMS..=MAXIMUM_EXPECTED_LIST_ITEMS).contains(&items) {
        return Err(PolicyBoundsError::MaximumItems(items));
    }
    Ok(items)
}

/// Complete relying-procedure expectations for strict verification.
///
/// Every expectation comes from independent trusted state such as the relying
/// procedure, a previously trusted binding, or a trusted requirement contract.
/// Copying values out of the JWS under verification proves nothing.
///
/// The two time bounds are private, so the only ways to a policy are the
/// checked conversions on this type and on
/// [`EvidenceVerificationPolicyDocument`], and no caller can state a bound the
/// contract forbids.
#[derive(Debug, Clone)]
pub struct EvidenceVerificationPolicy {
    pub assurance_profile: AssuranceProfile,
    pub issued_by: String,
    pub provided_by: String,
    pub requirement: String,
    pub evidence_type: String,
    pub purpose: String,
    pub audience: String,
    pub configuration_revision: String,
    /// The exact nonce from the independently retained original request.
    pub request_nonce: String,
    /// Expected role-bound opaque subject bindings as an unordered set of
    /// unique pairs. Subject order alone is never semantic.
    pub expected_subjects: Vec<ExpectedSubject>,
    /// Stable concept handles, identifiers, requiredness, value forms,
    /// cardinalities, and collection uniqueness.
    pub expected_outputs: Vec<ExpectedOutput>,
    /// Service key thumbprints that fail closed even if present in a stale or
    /// otherwise trusted JWKS document.
    pub revoked_key_ids: Vec<String>,
    /// The channels this procedure accepts. Absence in a policy document
    /// means `source` only.
    pub accepted_channels: Vec<ChannelKind>,
    /// Longest acceptable `observedAt - presentedCredential.issuedAt`, applied
    /// to `holder-presented` assertions only. Read it with
    /// [`EvidenceVerificationPolicy::maximum_credential_age`].
    maximum_credential_age: Option<Duration>,
    /// Longest acceptable `validUntil - issuedAt` interval. Read it with
    /// [`EvidenceVerificationPolicy::maximum_assertion_lifetime`].
    maximum_assertion_lifetime: Duration,
    pub now: DateTime<Utc>,
    /// Read it with [`EvidenceVerificationPolicy::clock_skew`].
    clock_skew: Duration,
    /// `None` under a version 1 policy, which refuses a credential carrying
    /// `status`. Read it with [`EvidenceVerificationPolicy::credential_status`].
    credential_status: Option<CredentialStatusPolicy>,
}

/// The apiVersion every version 1 audience-scoped verification policy
/// declares.
pub const VERIFICATION_POLICY_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/verification-policy/v1";
/// The apiVersion of a version 2 audience-scoped verification policy, which
/// adds `credentialStatus`.
pub const VERIFICATION_POLICY_API_VERSION_V2: &str =
    "id.registrystack.org/formats/evidence/verification-policy/v2";
/// The kind every audience-scoped verification policy declares.
pub const VERIFICATION_POLICY_KIND: &str = "EvidenceVerificationPolicy";
/// The apiVersion every version 1 holder-bound verification policy declares.
pub const HOLDER_BOUND_POLICY_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/holder-bound-verification-policy/v1";
/// The apiVersion of a version 2 holder-bound verification policy, which adds
/// `credentialStatus`.
pub const HOLDER_BOUND_POLICY_API_VERSION_V2: &str =
    "id.registrystack.org/formats/evidence/holder-bound-verification-policy/v2";
/// The kind every holder-bound verification policy declares.
pub const HOLDER_BOUND_POLICY_KIND: &str = "EvidenceHolderBoundVerificationPolicy";

/// The audience-scoped policy format version.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum VerificationPolicyApiVersion {
    #[default]
    #[serde(rename = "id.registrystack.org/formats/evidence/verification-policy/v1")]
    V1,
    #[serde(rename = "id.registrystack.org/formats/evidence/verification-policy/v2")]
    V2,
}

/// The required audience-scoped policy document kind.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum VerificationPolicyKind {
    #[default]
    EvidenceVerificationPolicy,
}

/// The holder-bound policy format version.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum HolderBoundPolicyApiVersion {
    #[default]
    #[serde(rename = "id.registrystack.org/formats/evidence/holder-bound-verification-policy/v1")]
    V1,
    #[serde(rename = "id.registrystack.org/formats/evidence/holder-bound-verification-policy/v2")]
    V2,
}

/// The required holder-bound policy document kind.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum HolderBoundPolicyKind {
    #[default]
    EvidenceHolderBoundVerificationPolicy,
}

/// Closed wire document for independently retained verification expectations.
///
/// The runtime-facing policy keeps an explicit verification instant and Rust
/// durations. This document is the serializable form used by offline operator
/// boundaries, including the local pre-response context. It never learns
/// expectations from the response it is asked to verify.
///
/// Reading one refuses the two time bounds the contract forbids, so an
/// out-of-contract document never reaches verification.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceVerificationPolicyDocument {
    pub api_version: VerificationPolicyApiVersion,
    pub kind: VerificationPolicyKind,
    pub expected_assurance_profile: AssuranceProfile,
    pub issued_by: String,
    pub provided_by: String,
    pub requirement: String,
    pub evidence_type: String,
    pub purpose: String,
    pub audience: String,
    pub configuration_revision: String,
    /// The exact nonce from the independently retained original request.
    pub request_nonce: String,
    pub expected_subjects: Vec<ExpectedSubjectDocument>,
    pub expected_outputs: Vec<ExpectedOutputDocument>,
    pub revoked_key_ids: Vec<String>,
    /// Absent means `source` only.
    #[serde(
        default = "default_accepted_channels",
        skip_serializing_if = "is_default_accepted_channels"
    )]
    pub accepted_channels: Vec<ChannelKind>,
    /// Applies to `holder-presented` assertions only. Absent means no bound.
    #[serde(
        default,
        deserialize_with = "read_credential_age_seconds",
        skip_serializing_if = "Option::is_none"
    )]
    pub maximum_credential_age_seconds: Option<u64>,
    #[serde(deserialize_with = "read_assertion_lifetime_seconds")]
    pub maximum_assertion_lifetime_seconds: u64,
    #[serde(default, deserialize_with = "read_clock_skew_seconds")]
    pub clock_skew_seconds: u64,
    /// Version 2 only. Absent under version 2 means every default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_status: Option<CredentialStatusDocument>,
}

fn read_assertion_lifetime_seconds<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let seconds = u64::deserialize(deserializer)?;
    checked_assertion_lifetime(seconds).map_err(serde::de::Error::custom)?;
    Ok(seconds)
}

fn read_clock_skew_seconds<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let seconds = u64::deserialize(deserializer)?;
    checked_clock_skew(seconds).map_err(serde::de::Error::custom)?;
    Ok(seconds)
}

/// The binding mode a holder-bound policy document declares.
///
/// The contract states it as a constant rather than an enumeration, so the
/// document carries a one-value declaration and no other mode can be written
/// into it. Reading it is what keeps the two documents apart from the first
/// member onwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HolderBoundDeclaration {
    HolderBound,
}

/// Complete relying-procedure expectations for verifying a holder-bound
/// presentation.
///
/// It differs from the Version 1 policy in what a holder-bound assertion is:
/// there is no audience and no request nonce to compare, because the assertion
/// names no relying party, and there is instead a challenge the relying party
/// itself issued and a bound on how stale the proof answering it may be.
///
/// The expected subject bindings are pinned trusted state exactly as in the
/// Version 1 policy. A holder-bound binding is an HMAC under a deployment
/// secret, so a relying party cannot derive one from the holder key and this
/// type carries nothing that could be mistaken for a derivation input.
///
/// The three time bounds are private, so the only ways to a policy are the
/// checked conversions on this type and on
/// [`HolderBoundPresentationPolicyDocument`].
#[derive(Debug, Clone)]
pub struct HolderBoundPresentationPolicy {
    pub assurance_profile: AssuranceProfile,
    pub issued_by: String,
    pub provided_by: String,
    pub requirement: String,
    pub evidence_type: String,
    /// The purpose the credential was issued under, compared as signed
    /// issuance provenance and never as a limit on what the relying party may
    /// now do with the assertion.
    pub issuance_purpose: String,
    pub configuration_revision: String,
    /// Expected role-bound opaque subject bindings, pinned from independent
    /// trusted state and never recomputed.
    pub expected_subjects: Vec<ExpectedSubject>,
    pub expected_outputs: Vec<ExpectedOutput>,
    /// Service key thumbprints that fail closed even if present in a stale or
    /// otherwise trusted JWKS document. It denies service signing keys and
    /// never holder keys.
    pub revoked_key_ids: Vec<String>,
    /// The audience the relying party itself put in the challenge it issued.
    pub key_binding_audience: String,
    /// The exact challenge the relying party issued and retained. Comparing it
    /// is an equality check: retiring a challenge belongs to the relying
    /// party's own challenge lifecycle, not to this type.
    pub key_binding_nonce: String,
    /// RFC 7638 thumbprint of a pre-established holder key, when the relying
    /// party already knows which holder it is talking to. Possession is proven
    /// by the key-binding signature over the credential's own confirmation
    /// key, so this is an additional expectation rather than a requirement.
    pub expected_holder_key_thumbprint: Option<String>,
    /// The channels this procedure accepts. Absence in a policy document
    /// means `source` only.
    pub accepted_channels: Vec<ChannelKind>,
    /// Longest acceptable `observedAt - presentedCredential.issuedAt`, applied
    /// to `holder-presented` assertions only. Read it with
    /// [`HolderBoundPresentationPolicy::maximum_credential_age`].
    maximum_credential_age: Option<Duration>,
    /// Read it with
    /// [`HolderBoundPresentationPolicy::maximum_assertion_lifetime`].
    maximum_assertion_lifetime: Duration,
    /// Read it with [`HolderBoundPresentationPolicy::maximum_key_binding_age`].
    maximum_key_binding_age: Duration,
    pub now: DateTime<Utc>,
    /// Read it with [`HolderBoundPresentationPolicy::clock_skew`].
    clock_skew: Duration,
    /// `None` under a version 1 policy, which refuses a credential carrying
    /// `status`. Read it with
    /// [`HolderBoundPresentationPolicy::credential_status`].
    credential_status: Option<CredentialStatusPolicy>,
}

/// Closed wire document for holder-bound presentation expectations.
///
/// It is the serializable form the `evidence verify-presentation` operator
/// boundary reads. Both documents are closed to unknown members and this one
/// declares its mode, so neither is ever read under the other's rules.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HolderBoundPresentationPolicyDocument {
    pub api_version: HolderBoundPolicyApiVersion,
    pub kind: HolderBoundPolicyKind,
    pub subject_binding: HolderBoundDeclaration,
    pub expected_assurance_profile: AssuranceProfile,
    pub issued_by: String,
    pub provided_by: String,
    pub requirement: String,
    pub evidence_type: String,
    pub expected_issuance_purpose: String,
    pub configuration_revision: String,
    pub expected_subjects: Vec<ExpectedSubjectDocument>,
    pub expected_outputs: Vec<ExpectedOutputDocument>,
    pub revoked_key_ids: Vec<String>,
    #[serde(deserialize_with = "read_assertion_lifetime_seconds")]
    pub maximum_assertion_lifetime_seconds: u64,
    pub key_binding_audience: String,
    pub key_binding_nonce: String,
    #[serde(deserialize_with = "read_key_binding_age_seconds")]
    pub maximum_key_binding_age_seconds: u64,
    #[serde(default, deserialize_with = "read_clock_skew_seconds")]
    pub clock_skew_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_holder_key_thumbprint: Option<String>,
    /// Absent means `source` only.
    #[serde(
        default = "default_accepted_channels",
        skip_serializing_if = "is_default_accepted_channels"
    )]
    pub accepted_channels: Vec<ChannelKind>,
    /// Applies to `holder-presented` assertions only. Absent means no bound.
    #[serde(
        default,
        deserialize_with = "read_credential_age_seconds",
        skip_serializing_if = "Option::is_none"
    )]
    pub maximum_credential_age_seconds: Option<u64>,
    /// Version 2 only. Absent under version 2 means every default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_status: Option<CredentialStatusDocument>,
}

fn read_key_binding_age_seconds<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let seconds = u64::deserialize(deserializer)?;
    checked_key_binding_age(seconds).map_err(serde::de::Error::custom)?;
    Ok(seconds)
}

impl HolderBoundPresentationPolicyDocument {
    /// The runtime-facing policy for one verification instant, or a refusal
    /// when the document states a bound the contract forbids.
    pub fn try_into_policy(
        self,
        now: DateTime<Utc>,
    ) -> Result<HolderBoundPresentationPolicy, PolicyBoundsError> {
        let HolderBoundDeclaration::HolderBound = self.subject_binding;
        let maximum_assertion_lifetime =
            checked_assertion_lifetime(self.maximum_assertion_lifetime_seconds)?;
        let maximum_key_binding_age =
            checked_key_binding_age(self.maximum_key_binding_age_seconds)?;
        let clock_skew = checked_clock_skew(self.clock_skew_seconds)?;
        let accepted_channels = checked_accepted_channels(self.accepted_channels)?;
        let maximum_credential_age = self
            .maximum_credential_age_seconds
            .map(checked_credential_age)
            .transpose()?;
        let credential_status = credential_status_of(
            self.api_version == HolderBoundPolicyApiVersion::V2,
            self.credential_status,
        )?;
        Ok(HolderBoundPresentationPolicy {
            assurance_profile: self.expected_assurance_profile,
            issued_by: self.issued_by,
            provided_by: self.provided_by,
            requirement: self.requirement,
            evidence_type: self.evidence_type,
            issuance_purpose: self.expected_issuance_purpose,
            configuration_revision: self.configuration_revision,
            expected_subjects: self
                .expected_subjects
                .into_iter()
                .map(|subject| ExpectedSubject {
                    role: subject.role,
                    binding: subject.binding,
                })
                .collect(),
            expected_outputs: self
                .expected_outputs
                .into_iter()
                .map(|output| {
                    Ok(ExpectedOutput {
                        handle: output.handle,
                        concept: output.concept,
                        required: output.required,
                        form: expected_value_form_document(output.form)?,
                    })
                })
                .collect::<Result<Vec<_>, PolicyBoundsError>>()?,
            revoked_key_ids: self.revoked_key_ids,
            key_binding_audience: self.key_binding_audience,
            key_binding_nonce: self.key_binding_nonce,
            expected_holder_key_thumbprint: self.expected_holder_key_thumbprint,
            accepted_channels,
            maximum_credential_age,
            maximum_assertion_lifetime,
            maximum_key_binding_age,
            now,
            clock_skew,
            credential_status,
        })
    }
}

impl HolderBoundPresentationPolicy {
    /// Longest acceptable `validUntil - issuedAt` interval.
    #[must_use]
    pub fn maximum_assertion_lifetime(&self) -> Duration {
        self.maximum_assertion_lifetime
    }

    /// Longest accepted interval between the key-binding JWT's `iat` and the
    /// verification instant.
    #[must_use]
    pub fn maximum_key_binding_age(&self) -> Duration {
        self.maximum_key_binding_age
    }

    /// Accepted clock skew tolerance, applied to assertion validity and to how
    /// far ahead of the verification instant a key-binding `iat` may sit.
    #[must_use]
    pub fn clock_skew(&self) -> Duration {
        self.clock_skew
    }

    /// Longest acceptable age of a presented credential at `observedAt`, when
    /// the policy states one.
    #[must_use]
    pub fn maximum_credential_age(&self) -> Option<Duration> {
        self.maximum_credential_age
    }

    /// How a credential carrying a status reference is judged; `None` under a
    /// version 1 policy, which refuses such a credential outright.
    #[must_use]
    pub fn credential_status(&self) -> Option<&CredentialStatusPolicy> {
        self.credential_status.as_ref()
    }

    /// Judge status-bearing credentials under `status`, as a version 2 policy
    /// document would.
    #[must_use]
    pub fn with_credential_status(mut self, status: CredentialStatusPolicy) -> Self {
        self.credential_status = Some(status);
        self
    }

    fn expectations(&self) -> EvidenceExpectations<'_> {
        EvidenceExpectations {
            subject_binding: SubjectBindingMode::HolderBound,
            accepted_channels: &self.accepted_channels,
            maximum_credential_age: self.maximum_credential_age,
            assurance_profile: self.assurance_profile,
            issued_by: &self.issued_by,
            provided_by: &self.provided_by,
            requirement: &self.requirement,
            evidence_type: &self.evidence_type,
            purpose: &self.issuance_purpose,
            audience: None,
            request_nonce: None,
            configuration_revision: &self.configuration_revision,
            expected_subjects: &self.expected_subjects,
            expected_outputs: &self.expected_outputs,
            maximum_assertion_lifetime: self.maximum_assertion_lifetime,
            now: self.now,
            clock_skew: self.clock_skew,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedSubjectDocument {
    pub role: String,
    pub binding: String,
}

impl std::fmt::Debug for ExpectedSubjectDocument {
    /// A binding is a pseudonymous per-subject identifier, so only the role is
    /// rendered.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExpectedSubjectDocument")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedOutputDocument {
    /// Stable client-facing handle for this concept. It is not copied into
    /// Evidence; relying-party results use it as their application-facing key.
    pub handle: String,
    pub concept: String,
    /// Whether a conforming assertion must disclose this output. Optional
    /// outputs remain closed: when present they still have to match this exact
    /// concept and form.
    pub required: bool,
    pub form: ExpectedFormDocument,
}

impl<'de> Deserialize<'de> for ExpectedOutputDocument {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            #[serde(default)]
            handle: Option<String>,
            concept: String,
            #[serde(default = "required_by_default")]
            required: bool,
            form: ExpectedFormDocument,
        }
        const fn required_by_default() -> bool {
            true
        }
        let wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            handle: wire
                .handle
                .unwrap_or_else(|| stable_legacy_output_handle(&wire.concept)),
            concept: wire.concept,
            required: wire.required,
            form: wire.form,
        })
    }
}

/// The closed expected value-form vocabulary as written in a policy document.
///
/// A form is a mapping whose `type` member names it. The list form writes its
/// item form and cardinality beside `type`; every other form writes `type`
/// alone, and each refuses a member it does not declare.
#[derive(Debug, Clone)]
pub enum ExpectedFormDocument {
    Scalar(ExpectedScalarFormDocument),
    List(ExpectedListFormDocument),
}

impl Serialize for ExpectedFormDocument {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        TaggedExpectedForm::from(self.clone()).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ExpectedFormDocument {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        TaggedExpectedForm::deserialize(deserializer).map(Self::from)
    }
}

/// [`ExpectedFormDocument`] as it is written: one variant per `type` value.
#[derive(Deserialize, Serialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    deny_unknown_fields,
    expecting = "a mapping whose `type` member names the form"
)]
enum TaggedExpectedForm {
    Boolean {},
    Integer {},
    String {},
    DateBucket {},
    TimeBucket {},
    EntityReference {},
    Structured {},
    List(ExpectedListDocument),
}

impl From<ExpectedFormDocument> for TaggedExpectedForm {
    fn from(form: ExpectedFormDocument) -> Self {
        match form {
            ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Boolean) => Self::Boolean {},
            ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Integer) => Self::Integer {},
            ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::String) => Self::String {},
            ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::DateBucket) => {
                Self::DateBucket {}
            }
            ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::TimeBucket) => {
                Self::TimeBucket {}
            }
            ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::EntityReference) => {
                Self::EntityReference {}
            }
            ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Structured) => {
                Self::Structured {}
            }
            ExpectedFormDocument::List(form) => Self::List(form.list),
        }
    }
}

impl From<TaggedExpectedForm> for ExpectedFormDocument {
    fn from(form: TaggedExpectedForm) -> Self {
        match form {
            TaggedExpectedForm::Boolean {} => Self::Scalar(ExpectedScalarFormDocument::Boolean),
            TaggedExpectedForm::Integer {} => Self::Scalar(ExpectedScalarFormDocument::Integer),
            TaggedExpectedForm::String {} => Self::Scalar(ExpectedScalarFormDocument::String),
            TaggedExpectedForm::DateBucket {} => {
                Self::Scalar(ExpectedScalarFormDocument::DateBucket)
            }
            TaggedExpectedForm::TimeBucket {} => {
                Self::Scalar(ExpectedScalarFormDocument::TimeBucket)
            }
            TaggedExpectedForm::EntityReference {} => {
                Self::Scalar(ExpectedScalarFormDocument::EntityReference)
            }
            TaggedExpectedForm::Structured {} => {
                Self::Scalar(ExpectedScalarFormDocument::Structured)
            }
            TaggedExpectedForm::List(list) => Self::List(ExpectedListFormDocument { list }),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExpectedScalarFormDocument {
    Boolean,
    Integer,
    String,
    DateBucket,
    TimeBucket,
    EntityReference,
    Structured,
}

/// The list form's members, held apart from the form that names them.
#[derive(Debug, Clone)]
pub struct ExpectedListFormDocument {
    pub list: ExpectedListDocument,
}

#[derive(Debug, Clone)]
pub struct ExpectedListDocument {
    pub items: ExpectedListItemFormDocument,
    pub minimum_items: usize,
    pub maximum_items: usize,
    pub unique: bool,
}

impl Serialize for ExpectedListDocument {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct as _;

        let legacy = matches!(self.items, ExpectedListItemFormDocument::LegacyAny);
        let mut state =
            serializer.serialize_struct("ExpectedListDocument", if legacy { 2 } else { 4 })?;
        if !legacy {
            state.serialize_field("items", &self.items)?;
        }
        state.serialize_field("minimumItems", &self.minimum_items)?;
        state.serialize_field("maximumItems", &self.maximum_items)?;
        if !legacy {
            state.serialize_field("unique", &self.unique)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for ExpectedListDocument {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            #[serde(default)]
            items: Option<ExpectedListItemFormDocument>,
            #[serde(deserialize_with = "read_minimum_items")]
            minimum_items: usize,
            #[serde(deserialize_with = "read_maximum_items")]
            maximum_items: usize,
            #[serde(default)]
            unique: Option<bool>,
        }

        let wire = Wire::deserialize(deserializer)?;
        let (items, unique) = match (wire.items, wire.unique) {
            (Some(items), Some(unique)) => (items, unique),
            (None, None) => (ExpectedListItemFormDocument::LegacyAny, false),
            _ => {
                return Err(serde::de::Error::custom(
                    "list items and unique must either both be present or both be absent",
                ))
            }
        };
        Ok(Self {
            items,
            minimum_items: wire.minimum_items,
            maximum_items: wire.maximum_items,
            unique,
        })
    }
}

/// The two item forms the Evidence payload contract permits inside a list.
/// Carrying this in policy prevents one collection form from satisfying the
/// other merely because both serialize as JSON arrays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExpectedListItemFormDocument {
    String,
    EntityReference,
    #[serde(skip)]
    #[doc(hidden)]
    LegacyAny,
}

fn read_minimum_items<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = usize::deserialize(deserializer)?;
    checked_minimum_items(items).map_err(serde::de::Error::custom)
}

fn read_maximum_items<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = usize::deserialize(deserializer)?;
    checked_maximum_items(items).map_err(serde::de::Error::custom)
}

impl EvidenceVerificationPolicyDocument {
    /// The runtime-facing policy for one verification instant, or a refusal when
    /// the document states a bound the contract forbids.
    ///
    /// Reading a document already refuses bounded fields, so this is what holds
    /// them for a document built in code, where the public fields accept any value.
    pub fn try_into_policy(
        self,
        now: DateTime<Utc>,
    ) -> Result<EvidenceVerificationPolicy, PolicyBoundsError> {
        let maximum_assertion_lifetime =
            checked_assertion_lifetime(self.maximum_assertion_lifetime_seconds)?;
        let clock_skew = checked_clock_skew(self.clock_skew_seconds)?;
        let accepted_channels = checked_accepted_channels(self.accepted_channels)?;
        let maximum_credential_age = self
            .maximum_credential_age_seconds
            .map(checked_credential_age)
            .transpose()?;
        let credential_status = credential_status_of(
            self.api_version == VerificationPolicyApiVersion::V2,
            self.credential_status,
        )?;
        Ok(EvidenceVerificationPolicy {
            assurance_profile: self.expected_assurance_profile,
            issued_by: self.issued_by,
            provided_by: self.provided_by,
            requirement: self.requirement,
            evidence_type: self.evidence_type,
            purpose: self.purpose,
            audience: self.audience,
            configuration_revision: self.configuration_revision,
            request_nonce: self.request_nonce,
            expected_subjects: self
                .expected_subjects
                .into_iter()
                .map(|subject| ExpectedSubject {
                    role: subject.role,
                    binding: subject.binding,
                })
                .collect(),
            expected_outputs: self
                .expected_outputs
                .into_iter()
                .map(|output| {
                    Ok(ExpectedOutput {
                        handle: output.handle,
                        concept: output.concept,
                        required: output.required,
                        form: expected_value_form_document(output.form)?,
                    })
                })
                .collect::<Result<Vec<_>, PolicyBoundsError>>()?,
            revoked_key_ids: self.revoked_key_ids,
            accepted_channels,
            maximum_credential_age,
            maximum_assertion_lifetime,
            now,
            clock_skew,
            credential_status,
        })
    }
}

fn expected_value_form_document(
    document: ExpectedFormDocument,
) -> Result<ExpectedValueForm, PolicyBoundsError> {
    Ok(match document {
        ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Boolean) => {
            ExpectedValueForm::Boolean
        }
        ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Integer) => {
            ExpectedValueForm::Integer
        }
        ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::String) => {
            ExpectedValueForm::String
        }
        ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::DateBucket) => {
            ExpectedValueForm::DateBucket
        }
        ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::TimeBucket) => {
            ExpectedValueForm::TimeBucket
        }
        ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::EntityReference) => {
            ExpectedValueForm::EntityReference
        }
        ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Structured) => {
            ExpectedValueForm::Structured
        }
        ExpectedFormDocument::List(wrapper) => ExpectedValueForm::List {
            item_form: match wrapper.list.items {
                ExpectedListItemFormDocument::String => ExpectedListItemForm::String,
                ExpectedListItemFormDocument::EntityReference => {
                    ExpectedListItemForm::EntityReference
                }
                ExpectedListItemFormDocument::LegacyAny => ExpectedListItemForm::LegacyAny,
            },
            minimum_items: checked_minimum_items(wrapper.list.minimum_items)?,
            maximum_items: checked_maximum_items(wrapper.list.maximum_items)?,
            unique: wrapper.list.unique,
        },
    })
}

impl EvidenceVerificationPolicy {
    /// Longest acceptable `validUntil - issuedAt` interval, within the bounds
    /// the verification policy contract states.
    #[must_use]
    pub fn maximum_assertion_lifetime(&self) -> Duration {
        self.maximum_assertion_lifetime
    }

    /// Accepted clock skew tolerance, within the same contract's bound.
    #[must_use]
    pub fn clock_skew(&self) -> Duration {
        self.clock_skew
    }

    /// Longest acceptable age of a presented credential at `observedAt`, when
    /// the policy states one.
    #[must_use]
    pub fn maximum_credential_age(&self) -> Option<Duration> {
        self.maximum_credential_age
    }

    /// Accept the named channels in addition to nothing else, replacing the
    /// default of `source` only. An empty or repeating list is refused.
    pub fn with_accepted_channels(
        mut self,
        channels: Vec<ChannelKind>,
    ) -> Result<Self, PolicyBoundsError> {
        self.accepted_channels = checked_accepted_channels(channels)?;
        Ok(self)
    }

    /// Bound the age of a presented credential at `observedAt`. It applies to
    /// `holder-presented` assertions only.
    pub fn with_maximum_credential_age_seconds(
        mut self,
        seconds: u64,
    ) -> Result<Self, PolicyBoundsError> {
        self.maximum_credential_age = Some(checked_credential_age(seconds)?);
        Ok(self)
    }

    /// How a credential carrying a status reference is judged; `None` under a
    /// version 1 policy, which refuses such a credential outright.
    #[must_use]
    pub fn credential_status(&self) -> Option<&CredentialStatusPolicy> {
        self.credential_status.as_ref()
    }

    /// Judge status-bearing credentials under `status`, as a version 2 policy
    /// document would.
    #[must_use]
    pub fn with_credential_status(mut self, status: CredentialStatusPolicy) -> Self {
        self.credential_status = Some(status);
        self
    }

    fn expectations(&self) -> EvidenceExpectations<'_> {
        EvidenceExpectations {
            subject_binding: SubjectBindingMode::AudienceScoped,
            accepted_channels: &self.accepted_channels,
            maximum_credential_age: self.maximum_credential_age,
            assurance_profile: self.assurance_profile,
            issued_by: &self.issued_by,
            provided_by: &self.provided_by,
            requirement: &self.requirement,
            evidence_type: &self.evidence_type,
            purpose: &self.purpose,
            audience: Some(&self.audience),
            request_nonce: Some(&self.request_nonce),
            configuration_revision: &self.configuration_revision,
            expected_subjects: &self.expected_subjects,
            expected_outputs: &self.expected_outputs,
            maximum_assertion_lifetime: self.maximum_assertion_lifetime,
            now: self.now,
            clock_skew: self.clock_skew,
        }
    }

    /// Build expectations from evidence accepted in an original trusted
    /// transaction, for later re-verification of the stored response.
    ///
    /// This is only meaningful when `evidence` was itself verified and
    /// accepted at transaction time and then retained under the relying
    /// party's record policy. Parsing an untrusted JWS and passing its own
    /// values back as expectations proves nothing. The expected nonce comes
    /// from the independently retained original request, never from the
    /// response.
    ///
    /// The two time bounds are the relying party's own, stated in seconds as the
    /// contract states them, and a value the contract forbids is refused rather
    /// than honoured.
    pub fn from_accepted_transaction(
        evidence: &Evidence,
        retained_request_nonce: &str,
        maximum_assertion_lifetime_seconds: u64,
        now: DateTime<Utc>,
        clock_skew_seconds: u64,
    ) -> Result<Self, PolicyBoundsError> {
        let maximum_assertion_lifetime =
            checked_assertion_lifetime(maximum_assertion_lifetime_seconds)?;
        let clock_skew = checked_clock_skew(clock_skew_seconds)?;
        Ok(Self {
            assurance_profile: evidence.assurance_profile,
            issued_by: evidence.issued_by.clone(),
            provided_by: evidence.provided_by.clone(),
            requirement: evidence.supports_requirement.clone(),
            evidence_type: evidence.is_conformant_to.clone(),
            purpose: evidence.purpose.clone(),
            // The Version 1 policy document pins one audience. A holder-bound
            // assertion names none, so no such document describes it, and this
            // refuses rather than inventing one.
            audience: evidence
                .audience
                .clone()
                .ok_or(PolicyBoundsError::HolderBound)?,
            configuration_revision: evidence.configuration_revision.clone(),
            request_nonce: retained_request_nonce.to_owned(),
            expected_subjects: evidence
                .subjects
                .iter()
                .map(|subject| ExpectedSubject {
                    role: subject.role.clone(),
                    binding: subject.binding.clone(),
                })
                .collect(),
            expected_outputs: evidence
                .supported_values
                .iter()
                .map(|value| ExpectedOutput {
                    handle: stable_legacy_output_handle(&value.provides_value_for),
                    concept: value.provides_value_for.clone(),
                    required: true,
                    form: expected_form_of(&value.value),
                })
                .collect(),
            revoked_key_ids: Vec::new(),
            accepted_channels: default_accepted_channels(),
            maximum_credential_age: None,
            maximum_assertion_lifetime,
            now,
            clock_skew,
            credential_status: None,
        })
    }
}

/// A stored Version 1 assertion predates public concept handles. Give that
/// legacy re-verification path a deterministic, syntax-valid handle derived
/// only from the already-trusted concept identifier. Fresh procedures use the
/// published handle instead.
fn stable_legacy_output_handle(concept: &str) -> String {
    let digest = Sha256::digest(concept.as_bytes());
    let encoded = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("concept-{encoded}")
}

fn expected_form_of(value: &crate::model::PublicValue) -> ExpectedValueForm {
    use crate::model::{BucketForm, PublicValue};
    match value {
        PublicValue::Boolean(_) => ExpectedValueForm::Boolean,
        PublicValue::Integer(_) => ExpectedValueForm::Integer,
        PublicValue::String(_) => ExpectedValueForm::String,
        PublicValue::Bucket(bucket) => {
            if bucket.form == BucketForm::DateBucket {
                ExpectedValueForm::DateBucket
            } else {
                ExpectedValueForm::TimeBucket
            }
        }
        PublicValue::EntityReference(_) => ExpectedValueForm::EntityReference,
        PublicValue::Structured(_) => ExpectedValueForm::Structured,
        PublicValue::List(items) => ExpectedValueForm::List {
            item_form: items
                .first()
                .map_or(ExpectedListItemForm::String, |item| match item {
                    crate::model::ScalarOrEntityReference::String(_) => {
                        ExpectedListItemForm::String
                    }
                    crate::model::ScalarOrEntityReference::EntityReference(_) => {
                        ExpectedListItemForm::EntityReference
                    }
                }),
            minimum_items: items.len(),
            maximum_items: items.len(),
            unique: true,
        },
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExpectedSubject {
    pub role: String,
    pub binding: String,
}

impl std::fmt::Debug for ExpectedSubject {
    /// A binding is a pseudonymous per-subject identifier, so only the role is
    /// rendered.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExpectedSubject")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct ExpectedOutput {
    pub handle: String,
    pub concept: String,
    pub required: bool,
    pub form: ExpectedValueForm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedListItemForm {
    String,
    EntityReference,
    #[doc(hidden)]
    LegacyAny,
}

/// Closed expected form for one disclosed Supported Value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedValueForm {
    Boolean,
    Integer,
    String,
    DateBucket,
    TimeBucket,
    EntityReference,
    Structured,
    List {
        item_form: ExpectedListItemForm,
        minimum_items: usize,
        maximum_items: usize,
        unique: bool,
    },
}

/// Result of verifying a stored signed response.
///
/// A returned report means the trusted key signed the exact payload and every
/// policy expectation held. Current usability is reported separately so an
/// expired assertion can remain cryptographically authentic without being
/// treated as current evidence.
#[derive(Debug)]
pub struct VerificationReport {
    pub evidence: Evidence,
    pub currently_valid: bool,
    /// The credential's Token Status List reference, read from its
    /// issuer-signed payload on the origin of its `iss`. `None` when the
    /// credential carries no `status`, which only a version 2 policy admits.
    /// The status itself is judged separately, after every other check, by
    /// [`check_credential_status`] and [`CredentialStatusPolicy::decide`].
    pub status: Option<StatusReference>,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum VerificationError {
    #[error("flattened JWS is malformed")]
    MalformedJws,
    #[error("protected JWS header is not allowed")]
    ProtectedHeader,
    #[error("JWS key identifier is unknown or ambiguous")]
    Key,
    #[error("JWS signature is invalid")]
    Signature,
    #[error("Evidence payload is malformed")]
    Payload,
    #[error("Evidence payload does not match the relying procedure")]
    Policy,
    #[error("Evidence payload is outside its validity interval")]
    Time,
    #[error("SD-JWT VC disclosures do not match the signed digests")]
    Disclosure,
    /// The presentation did not establish that the presenter held the private
    /// key the credential confirms.
    ///
    /// It covers an absent key-binding JWT, a signer other than the
    /// confirmation key, a rejected header member or algorithm, a mismatched
    /// audience, challenge, or `sd_hash`, and an `iat` outside the accepted
    /// window. It says nothing about whether the presentation was presented
    /// before: no state records that.
    #[error("SD-JWT VC key binding does not prove the presenter held the confirmed key")]
    KeyBinding,
    /// The credential's status list says it is suspended or revoked, or no
    /// usable list was available and the policy refuses an unavailable
    /// status. Raised only after every other check passed.
    #[error("the credential status does not allow the credential to be accepted")]
    Status,
}

impl VerificationError {
    /// A stable, machine-readable name for which kind of verification failure
    /// this is.
    ///
    /// It exists for callers that want to branch or aggregate on the failure
    /// without matching this crate's enum directly: a metric label, a
    /// structured log field, or a language binding that carries the
    /// discriminant across a boundary a Rust enum cannot cross. The rendered
    /// message is for people and may be reworded; these names are part of the
    /// crate's contract and will not be renamed.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::MalformedJws => "malformed-jws",
            Self::ProtectedHeader => "protected-header",
            Self::Key => "key",
            Self::Signature => "signature",
            Self::Payload => "payload",
            Self::Policy => "policy",
            Self::Time => "time",
            Self::Disclosure => "disclosure",
            Self::KeyBinding => "key-binding",
            Self::Status => "status",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedHeader {
    alg: String,
    kid: String,
    typ: String,
    cty: String,
}

/// The SD-JWT VC header carries no `cty`: the credential type travels in the
/// signed `vct` claim.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SdJwtHeader {
    alg: String,
    kid: String,
    typ: String,
    /// A certificate chain the issuer offers for the signing key. It is never
    /// trusted on its own: it is accepted only when its leaf equals the leaf
    /// the pinned key set carries for the same `kid`.
    #[serde(default)]
    x5c: Option<Value>,
}

/// Most certificates an `x5c` value may hold, matching the platform chain
/// bound.
const MAX_X5C_CERTIFICATES: usize = 8;
/// Largest DER certificate an `x5c` entry may decode to.
const MAX_X5C_CERTIFICATE_BYTES: usize = 16 * 1024;

/// The DER bytes of the first certificate of an `x5c` value, after checking
/// the whole value is a bounded array of standard-base64 strings. The
/// certificates are compared as bytes and never parsed here.
fn x5c_leaf(value: &Value) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::STANDARD;
    let entries = value.as_array()?;
    if entries.is_empty() || entries.len() > MAX_X5C_CERTIFICATES {
        return None;
    }
    let mut leaf = None;
    for entry in entries {
        let der = STANDARD.decode(entry.as_str()?).ok()?;
        if der.is_empty() || der.len() > MAX_X5C_CERTIFICATE_BYTES {
            return None;
        }
        leaf.get_or_insert(der);
    }
    leaf
}

/// One pinned verification key and, when the key set carries one, the leaf of
/// the certificate chain the issuer published for it.
struct TrustedKey {
    jwk: PublicJwk,
    x5c_leaf: Option<Vec<u8>>,
}

/// Whether a pinned trusted key set is one this verifier could ever use.
///
/// Verification applies this rule to every response, so a key set that fails it
/// can never verify anything. Exposing it lets a relying party apply it once,
/// where it pinned the set, instead of learning per response that the pinning
/// decision was unusable. The rule stays owned here: this is the same check
/// verification performs, not a restatement of it.
pub fn trusted_keys_are_usable(trusted_jwks: &JwksDocument) -> Result<(), VerificationError> {
    trusted_keys(trusted_jwks).map(|_| ())
}

/// Strict one-call verification: cryptographic authenticity, every policy
/// expectation, and current validity must all hold.
pub fn verify_flattened_jws(
    serialized_jws: &[u8],
    trusted_jwks: &JwksDocument,
    policy: &EvidenceVerificationPolicy,
) -> Result<Evidence, VerificationError> {
    let report = verify_flattened_jws_report(serialized_jws, trusted_jwks, policy)?;
    if !report.currently_valid {
        return Err(VerificationError::Time);
    }
    Ok(report.evidence)
}

/// Verify a stored signed response against a pinned trusted key set and the
/// complete independent policy, reporting cryptographic authenticity
/// separately from current validity.
pub fn verify_flattened_jws_report(
    serialized_jws: &[u8],
    trusted_jwks: &JwksDocument,
    policy: &EvidenceVerificationPolicy,
) -> Result<VerificationReport, VerificationError> {
    if serialized_jws.is_empty() || serialized_jws.len() > MAX_JWS_BYTES {
        return Err(VerificationError::MalformedJws);
    }
    let strict = parse_json_strict(serialized_jws).map_err(|_| VerificationError::MalformedJws)?;
    let jws: FlattenedJws =
        serde_json::from_value(strict).map_err(|_| VerificationError::MalformedJws)?;

    let protected_bytes = decode_bounded(
        &jws.protected,
        MAX_PROTECTED_BYTES,
        VerificationError::ProtectedHeader,
    )?;
    let protected_strict =
        parse_json_strict(&protected_bytes).map_err(|_| VerificationError::ProtectedHeader)?;
    let protected: ProtectedHeader =
        serde_json::from_value(protected_strict).map_err(|_| VerificationError::ProtectedHeader)?;
    if protected.alg != "ES256"
        || protected.typ != EVIDENCE_JWS_TYP
        || protected.cty != EVIDENCE_JWS_CTY
        || !key_identifier_is_thumbprint(&protected.kid)
    {
        return Err(VerificationError::ProtectedHeader);
    }
    validate_revocations(&policy.revoked_key_ids)?;
    if policy
        .revoked_key_ids
        .iter()
        .any(|kid| kid == &protected.kid)
    {
        return Err(VerificationError::Key);
    }

    let keys = trusted_keys(trusted_jwks)?;
    let key = &keys.get(&protected.kid).ok_or(VerificationError::Key)?.jwk;
    if key.algorithm().ok() != Some(SigningAlgorithm::Es256) {
        return Err(VerificationError::Key);
    }
    let signature = decode_bounded(
        &jws.signature,
        MAX_PROTECTED_BYTES,
        VerificationError::Signature,
    )?;
    let signing_input = [jws.protected.as_bytes(), b".", jws.payload.as_bytes()].concat();
    verify(&signing_input, &signature, key).map_err(|_| VerificationError::Signature)?;

    // Parse and act on the payload only after signature verification.
    let payload = decode_bounded(&jws.payload, MAX_PAYLOAD_BYTES, VerificationError::Payload)?;
    let payload_strict = parse_json_strict(&payload).map_err(|_| VerificationError::Payload)?;
    if !evidence_contract_accepts(&payload_strict).map_err(|_| VerificationError::Payload)? {
        return Err(VerificationError::Payload);
    }
    let evidence: Evidence =
        serde_json::from_value(payload_strict).map_err(|_| VerificationError::Payload)?;
    let currently_valid = validate_policy(&evidence, &policy.expectations())?;
    // The signed JWS payload is the closed Evidence contract, which has no
    // status member.
    Ok(VerificationReport {
        evidence,
        currently_valid,
        status: None,
    })
}

/// Strict one-call verification of an issued SD-JWT VC: cryptographic
/// authenticity, resolution of every presented disclosure, every policy
/// expectation, and current validity must all hold.
///
/// It fetches no status list, so a credential that carries a status
/// reference has an unavailable status, decided under the policy's
/// `credentialStatus` rule: refused unless the policy accepts an unavailable
/// status. To judge the status from its list, call
/// [`verify_sd_jwt_vc_report`] and [`check_credential_status`].
pub fn verify_sd_jwt_vc(
    serialized: &[u8],
    trusted_jwks: &JwksDocument,
    policy: &EvidenceVerificationPolicy,
) -> Result<Evidence, VerificationError> {
    let report = verify_sd_jwt_vc_report(serialized, trusted_jwks, policy)?;
    strict_result(report, policy.credential_status())
}

/// Verify an issued SD-JWT VC against a pinned trusted key set and the
/// complete independent policy, reporting cryptographic authenticity
/// separately from current validity.
///
/// A presentation may withhold whole outputs: a signed digest with no
/// presented disclosure is an output the holder left out. The policy's
/// expected outputs then decide the result, so withholding an output the
/// policy marks required is refused and withholding an optional one is
/// accepted. A structured value is disclosed whole or not at all.
/// A key-binding JWT is never accepted here: the serialization must end with
/// the trailing tilde that marks its absence.
pub fn verify_sd_jwt_vc_report(
    serialized: &[u8],
    trusted_jwks: &JwksDocument,
    policy: &EvidenceVerificationPolicy,
) -> Result<VerificationReport, VerificationError> {
    let serialized = bounded_utf8(serialized)?;
    let parsed = split_sd_jwt(serialized, false)?;
    let credential = verify_issuer_signed_credential(
        &parsed,
        trusted_jwks,
        &policy.revoked_key_ids,
        policy.credential_status.is_some(),
    )?;
    // An issued credential may confirm a holder key it was never presented
    // with. The confirmation is checked for shape and then carries no weight
    // here: this entry point proves nothing about possession.
    if let Some(confirmation) = &credential.confirmation {
        confirmed_holder_key(confirmation)?;
    }
    let currently_valid = validate_policy(&credential.evidence, &policy.expectations())?;
    let status = status_reference(&credential)?;
    Ok(VerificationReport {
        evidence: credential.evidence,
        currently_valid,
        status,
    })
}

/// Strict one-call verification of an SD-JWT VC presentation: everything
/// [`verify_sd_jwt_vc_presentation_report`] proves, and current validity as
/// well.
///
/// Like [`verify_sd_jwt_vc`], it fetches no status list, so a credential that
/// carries a status reference is decided as unavailable under the policy's
/// `credentialStatus` rule.
pub fn verify_sd_jwt_vc_presentation(
    serialized: &[u8],
    trusted_jwks: &JwksDocument,
    policy: &HolderBoundPresentationPolicy,
) -> Result<Evidence, VerificationError> {
    let report = verify_sd_jwt_vc_presentation_report(serialized, trusted_jwks, policy)?;
    strict_result(report, policy.credential_status())
}

/// The strict verdict on a report: current validity, then for a credential
/// that carries a status reference, the unavailable status no list was
/// fetched for. A report only carries a reference under a version 2 policy,
/// which always states a status rule.
fn strict_result(
    report: VerificationReport,
    credential_status: Option<&CredentialStatusPolicy>,
) -> Result<Evidence, VerificationError> {
    if !report.currently_valid {
        return Err(VerificationError::Time);
    }
    if report.status.is_some() {
        credential_status
            .ok_or(VerificationError::Payload)?
            .decide(StatusOutcome::Unavailable(StatusUnavailable::NotFetched))?;
    }
    Ok(report.evidence)
}

/// Verify a holder-bound SD-JWT VC presentation against a pinned trusted key
/// set and the complete independent policy, reporting cryptographic
/// authenticity separately from current validity.
///
/// The checks run in a fixed order and the order is part of the contract: the
/// issuer signature, resolution of every presented disclosure, the rebuilt
/// payload against the published contract, the confirmation the issuer signed,
/// the key-binding JWT, and only then the relying party's own expectations. A
/// failed possession proof therefore never runs a policy comparison, so it
/// cannot reveal whether the policy would have matched.
///
/// A presentation carries its key-binding JWT after the last tilde, so a
/// stored credential ending in a trailing tilde is refused here rather than
/// verified without possession, and an authentic credential whose proof fails
/// is rejected rather than reported as an issuer-only success.
///
/// Success proves the presenter held the confirmation key's private key when
/// the key-binding JWT was signed. It proves nothing about whether the same
/// presentation was verified before: the challenge is compared, not consumed,
/// and this function retains no state between calls. Retiring a challenge
/// belongs to the relying party's own challenge lifecycle.
pub fn verify_sd_jwt_vc_presentation_report(
    serialized: &[u8],
    trusted_jwks: &JwksDocument,
    policy: &HolderBoundPresentationPolicy,
) -> Result<VerificationReport, VerificationError> {
    let serialized = bounded_utf8(serialized)?;
    let parsed = split_sd_jwt(serialized, true)?;
    let key_binding = parsed.key_binding.ok_or(VerificationError::KeyBinding)?;
    let credential = verify_issuer_signed_credential(
        &parsed,
        trusted_jwks,
        &policy.revoked_key_ids,
        policy.credential_status.is_some(),
    )?;

    // Required here, unlike on the issued-credential path: without a signed
    // confirmation there is no key possession could be proven against.
    let confirmation = credential
        .confirmation
        .as_ref()
        .ok_or(VerificationError::KeyBinding)?;
    let holder_key = confirmed_holder_key(confirmation)?;
    let confirmation = HolderConfirmation {
        jwk: holder_jwk(&holder_key).map_err(|_| VerificationError::Payload)?,
        // The issuer writes the key identifier inside the confirmed JWK, so
        // the confirmation names exactly one method and nominates no separate
        // `kid` for the proof header to repeat.
        kid: None,
    };
    validate_key_binding_jwt(
        key_binding,
        &confirmation,
        parsed.sd_hash_input,
        &KeyBindingPolicy {
            audience: policy.key_binding_audience.clone(),
            nonce: policy.key_binding_nonce.clone(),
            max_age: policy.maximum_key_binding_age,
            max_future_skew: policy.clock_skew,
        },
        policy.now.timestamp(),
    )
    .map_err(|_| VerificationError::KeyBinding)?;

    // A pinned holder key authenticates a holder the relying party already
    // knows. Possession is proven above without it, so a mismatch here is one
    // more unmet expectation and reports the one policy class.
    if let Some(expected) = policy.expected_holder_key_thumbprint.as_deref() {
        let actual = holder_thumbprint(&holder_key).map_err(|_| VerificationError::Payload)?;
        if actual != expected {
            return Err(VerificationError::Policy);
        }
    }

    let currently_valid = validate_policy(&credential.evidence, &policy.expectations())?;
    let status = status_reference(&credential)?;
    Ok(VerificationReport {
        evidence: credential.evidence,
        currently_valid,
        status,
    })
}

/// The status reference of a credential whose every other check passed.
///
/// A `status` that is not exactly a `status_list` holding `idx` and `uri`, or
/// whose list sits on another origin than the credential's `iss`, refuses the
/// credential under the one policy class (`sd-jwt-vc-profile-v2.yaml`). The
/// rebuilt payload's `providedBy` is the signed `iss`: the claim mapping has
/// already refused a credential where the two differ.
fn status_reference(
    credential: &IssuerVerifiedCredential,
) -> Result<Option<StatusReference>, VerificationError> {
    credential
        .status
        .as_ref()
        .map(|status| {
            StatusReference::for_credential(status, &credential.evidence.provided_by)
                .map_err(|_| VerificationError::Policy)
        })
        .transpose()
}

/// Evaluate the status of a verified credential from its list token, or from
/// the token's absence, against the key set pinned for the credential.
///
/// Pure: the caller fetched the token, or could not, and supplies `now`. Call
/// it only for a report every other check accepted, with the policy's own
/// [`CredentialStatusPolicy`], and pass the outcome to
/// [`CredentialStatusPolicy::decide`]. A key the policy revokes never signs a
/// list, and a key set this verifier could not use yields an unavailable
/// status rather than an error.
#[must_use]
pub fn check_credential_status(
    reference: &StatusReference,
    token: Option<&[u8]>,
    trusted_jwks: &JwksDocument,
    revoked_key_ids: &[String],
    now: DateTime<Utc>,
    policy: &CredentialStatusPolicy,
) -> StatusOutcome {
    let Ok(keys) = trusted_keys(trusted_jwks) else {
        return StatusOutcome::Unavailable(StatusUnavailable::UnknownKey);
    };
    let issuer_keys = keys
        .into_iter()
        .filter(|(kid, _)| !revoked_key_ids.contains(kid))
        .map(|(_, trusted)| trusted.jwk)
        .collect::<Vec<_>>();
    policy.evaluate(reference, token, &issuer_keys, now)
}

/// One compact SD-JWT VC serialization, split into the parts verification
/// reads.
struct ParsedSdJwt<'a> {
    jwt: &'a str,
    encoded_disclosures: Vec<&'a str>,
    /// The serialization up to and including the last tilde, which RFC 9901
    /// section 4.3.1 hashes into `sd_hash`. It is hashed, never parsed.
    sd_hash_input: &'a str,
    /// The key-binding JWT, present exactly when one was expected.
    key_binding: Option<&'a str>,
}

/// Split one compact serialization under the rule the named input selects.
///
/// `expect_key_binding` is false for an issued credential, which must end with
/// the trailing tilde that marks the absence of a key-binding JWT, and true
/// for a presentation, which must not end with one and whose bytes after the
/// last tilde are the key-binding JWT. The two rules cannot both hold for the
/// same bytes, so naming the input decides which serialization is read and no
/// serialization is ever read under the other's rules. The trailing-tilde rule
/// is selected here, never relaxed.
fn split_sd_jwt(
    serialized: &str,
    expect_key_binding: bool,
) -> Result<ParsedSdJwt<'_>, VerificationError> {
    let (body, sd_hash_input, key_binding) = if expect_key_binding {
        // Everything after the last tilde is the proof. Bytes that end at a
        // tilde, or carry no tilde at all, offer none, and that is a failure to
        // prove possession rather than a malformed credential.
        let last_tilde = serialized.rfind('~').ok_or(VerificationError::KeyBinding)?;
        let (prefix, proof) = serialized.split_at(last_tilde + 1);
        if proof.is_empty() {
            return Err(VerificationError::KeyBinding);
        }
        (&serialized[..last_tilde], prefix, Some(proof))
    } else {
        let body = serialized
            .strip_suffix('~')
            .ok_or(VerificationError::MalformedJws)?;
        (body, serialized, None)
    };

    let mut segments = body.split('~');
    let jwt = segments.next().ok_or(VerificationError::MalformedJws)?;
    let encoded_disclosures: Vec<&str> = segments.collect();
    if encoded_disclosures.len() > MAX_DISCLOSURES
        || encoded_disclosures.iter().any(|value| value.is_empty())
    {
        return Err(VerificationError::MalformedJws);
    }
    Ok(ParsedSdJwt {
        jwt,
        encoded_disclosures,
        sd_hash_input,
        key_binding,
    })
}

fn bounded_utf8(serialized: &[u8]) -> Result<&str, VerificationError> {
    if serialized.is_empty() || serialized.len() > MAX_JWS_BYTES {
        return Err(VerificationError::MalformedJws);
    }
    std::str::from_utf8(serialized).map_err(|_| VerificationError::MalformedJws)
}

/// The issuer-signed part of one SD-JWT VC, verified and rebuilt.
struct IssuerVerifiedCredential {
    evidence: Evidence,
    /// The `cnf` member exactly as the issuer signed it, when there is one.
    /// Whether one is required is the caller's decision, because it depends on
    /// which serialization was named.
    confirmation: Option<Value>,
    /// The `status` member exactly as the issuer signed it, read only when the
    /// policy admits one. Its shape is judged once every other check passed.
    status: Option<Value>,
}

/// Verify the issuer signature over one split serialization, resolve every
/// disclosure, and rebuild the Evidence payload the signature covers.
///
/// This stops at the published payload contract. It compares no relying-party
/// expectation and takes no position on possession, so both entry points share
/// exactly the part of verification that is the issuer's statement.
///
/// `status_allowed` is true under a version 2 policy only. Then a `status`
/// claim is taken from the issuer-signed payload, and a disclosure named
/// `status` refuses the credential under the policy class. Under a version 1
/// policy `status` stays in the claim set, where the closed claim mapping
/// refuses it exactly as before.
fn verify_issuer_signed_credential(
    parsed: &ParsedSdJwt<'_>,
    trusted_jwks: &JwksDocument,
    revoked_key_ids: &[String],
    status_allowed: bool,
) -> Result<IssuerVerifiedCredential, VerificationError> {
    let jws = parse_compact_jws(
        parsed.jwt,
        &JwsLimits {
            max_compact_bytes: MAX_JWS_BYTES,
            max_header_bytes: MAX_PROTECTED_BYTES,
            max_payload_bytes: MAX_PAYLOAD_BYTES,
        },
    )
    .map_err(|error| match error {
        JwsError::InvalidHeader | JwsError::UnsupportedHeader => VerificationError::ProtectedHeader,
        _ => VerificationError::MalformedJws,
    })?;
    let header: SdJwtHeader = serde_json::from_value(Value::Object(jws.header().clone()))
        .map_err(|_| VerificationError::ProtectedHeader)?;
    if header.alg != "ES256"
        || header.typ != EVIDENCE_SD_JWT_VC_TYP
        || !key_identifier_is_thumbprint(&header.kid)
    {
        return Err(VerificationError::ProtectedHeader);
    }
    validate_revocations(revoked_key_ids)?;
    if revoked_key_ids.iter().any(|kid| kid == &header.kid) {
        return Err(VerificationError::Key);
    }

    let keys = trusted_keys(trusted_jwks)?;
    let trusted = keys.get(&header.kid).ok_or(VerificationError::Key)?;
    let key = &trusted.jwk;
    if key.algorithm().ok() != Some(SigningAlgorithm::Es256) {
        return Err(VerificationError::Key);
    }
    // Trust stays pinned: an `x5c` header is only a restatement of the leaf
    // the pinned key already carries. It is refused when the pinned key has no
    // chain, and the signature below is still checked with the pinned key.
    if let Some(offered) = &header.x5c {
        let offered_leaf = x5c_leaf(offered).ok_or(VerificationError::ProtectedHeader)?;
        if trusted.x5c_leaf.as_deref() != Some(offered_leaf.as_slice()) {
            return Err(VerificationError::ProtectedHeader);
        }
    }
    // The payload is reachable only once the signature verifies, and it is
    // parsed and acted on only after that.
    let payload_bytes = jws
        .verify(key, &[SigningAlgorithm::Es256])
        .map_err(|_| VerificationError::Signature)?;
    let payload_strict =
        parse_json_strict(payload_bytes).map_err(|_| VerificationError::Payload)?;
    let Value::Object(mut claims) = payload_strict else {
        return Err(VerificationError::Payload);
    };

    // Taken from the signed payload before any disclosure is resolved, so a
    // disclosed `status` can never stand in for the signed one.
    let status = if status_allowed {
        claims.remove(STATUS_CLAIM)
    } else {
        None
    };
    let digests = signed_digests(&mut claims)?;
    let disclosed = resolve_disclosures(&parsed.encoded_disclosures, &digests, &mut claims)?;
    if status_allowed
        && (claims.contains_key(STATUS_CLAIM)
            || disclosed.iter().any(|(name, _)| name == STATUS_CLAIM))
    {
        return Err(VerificationError::Policy);
    }
    // Taken out of the rebuilt claim set, not judged here: the confirmation is
    // an issuer-owned member, and what it has to satisfy depends on which
    // serialization the caller named.
    let confirmation = claims.remove("cnf");

    let payload = evidence_payload_from_claims(&claims, &disclosed)
        .map_err(|_| VerificationError::Payload)?;
    if !evidence_contract_accepts(&payload).map_err(|_| VerificationError::Payload)? {
        return Err(VerificationError::Payload);
    }
    let evidence: Evidence =
        serde_json::from_value(payload).map_err(|_| VerificationError::Payload)?;
    Ok(IssuerVerifiedCredential {
        evidence,
        confirmation,
        status,
    })
}

/// Take the signed digest set out of the claims. The set must be sorted and
/// free of duplicates, matching the issuance profile exactly.
fn signed_digests(claims: &mut Map<String, Value>) -> Result<Vec<String>, VerificationError> {
    if claims
        .remove("_sd_alg")
        .and_then(|alg| alg.as_str().map(str::to_owned))
        != Some("sha-256".to_string())
    {
        return Err(VerificationError::Disclosure);
    }
    let listed = claims
        .remove("_sd")
        .ok_or(VerificationError::Disclosure)?
        .as_array()
        .ok_or(VerificationError::Disclosure)?
        .iter()
        .map(|digest| digest.as_str().map(str::to_owned))
        .collect::<Option<Vec<String>>>()
        .ok_or(VerificationError::Disclosure)?;
    if listed.len() > MAX_DISCLOSURES
        || listed.windows(2).any(|pair| pair[0] >= pair[1])
        || listed.iter().any(|digest| digest.len() != 43)
    {
        return Err(VerificationError::Disclosure);
    }
    Ok(listed)
}

/// Resolve every presented disclosure against the signed digests. Each
/// presented disclosure must match exactly one signed digest, each must carry
/// a distinct name, and none may shadow a public claim.
///
/// The digest matching, duplicate and unreferenced-disclosure refusals and
/// name collisions are RFC 9901 section 7.1, run by
/// `registry_platform_sdjwt::resolve_disclosures` over the signed digest sets
/// alone. The public claims never reach it, so their members are not read as
/// selective-disclosure markers. What the Evidence issuance profile adds is
/// kept here: three-member disclosures with a salt inside the salt window, no
/// disclosure that is itself a marker carrier, bounded structured field names,
/// and presentation order in the result.
///
/// A holder may withhold whole outputs, so a signed digest with no presented
/// disclosure is an output the presentation leaves out, not an error. The
/// relying party's policy decides whether that output was required. A
/// structured value is all or nothing: when any field of one is presented,
/// every field must be, so a value is never shortened. A structured value
/// with no field presented is withheld whole and removed from the claim set.
fn resolve_disclosures(
    encoded: &[&str],
    digests: &[String],
    claims: &mut Map<String, Value>,
) -> Result<Vec<(String, Value)>, VerificationError> {
    let structured_claims = match claims.get("structuredValues") {
        None => Vec::new(),
        Some(Value::Object(metadata)) => metadata.keys().cloned().collect::<Vec<_>>(),
        Some(_) => return Err(VerificationError::Disclosure),
    };
    // The signed digest sets, in the shape the generic resolver reads: the
    // root set and one `_sd` set per structured claim.
    let mut signed = Map::new();
    signed.insert("_sd_alg".to_owned(), json!("sha-256"));
    signed.insert("_sd".to_owned(), json!(digests));
    // The number of field digests each structured claim signs.
    let mut signed_field_counts = BTreeMap::<String, usize>::new();
    for claim in structured_claims {
        let object = claims
            .get_mut(&claim)
            .and_then(Value::as_object_mut)
            .ok_or(VerificationError::Disclosure)?;
        if object.len() != 1 {
            return Err(VerificationError::Disclosure);
        }
        let nested = object
            .remove("_sd")
            .and_then(|value| value.as_array().cloned())
            .ok_or(VerificationError::Disclosure)?;
        let nested = nested
            .iter()
            .map(|digest| digest.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .ok_or(VerificationError::Disclosure)?;
        if nested.is_empty()
            || nested.len() > 64
            || nested.windows(2).any(|pair| pair[0] >= pair[1])
            || nested.iter().any(|digest| digest.len() != 43)
        {
            return Err(VerificationError::Disclosure);
        }
        signed_field_counts.insert(claim.clone(), nested.len());
        signed.insert(claim, json!({ "_sd": nested }));
    }

    let presented = encoded
        .iter()
        .map(|disclosure| read_presented_disclosure(disclosure))
        .collect::<Result<Vec<_>, _>>()?;
    let mut resolved = resolve_rfc9901_disclosures(
        &signed,
        encoded,
        &SdJwtLimits {
            max_serialized_bytes: MAX_JWS_BYTES,
            max_disclosures: MAX_DISCLOSURES,
            max_disclosure_bytes: MAX_DISCLOSURE_BYTES,
            max_depth: DISCLOSURE_MAX_DEPTH,
            max_nodes: DISCLOSURE_MAX_NODES,
        },
    )
    .map_err(|_| VerificationError::Disclosure)?;

    for (claim, signed_count) in signed_field_counts {
        let Some(Value::Object(fields)) = resolved.remove(&claim) else {
            return Err(VerificationError::Disclosure);
        };
        if fields
            .keys()
            .any(|name| !structured_field_name_is_valid(name))
        {
            return Err(VerificationError::Disclosure);
        }
        if fields.len() == signed_count {
            claims.insert(claim, Value::Object(fields));
        } else if fields.is_empty() {
            withhold_structured_claim(claims, &claim)?;
        } else {
            return Err(VerificationError::Disclosure);
        }
    }

    // Presentation order, which the rebuilt payload's value order follows.
    let mut disclosed = Vec::new();
    for disclosure in presented
        .iter()
        .filter(|disclosure| digests.contains(&disclosure.digest))
    {
        let value = resolved
            .remove(&disclosure.name)
            .ok_or(VerificationError::Disclosure)?;
        if claims.contains_key(&disclosure.name) {
            return Err(VerificationError::Disclosure);
        }
        disclosed.push((disclosure.name.clone(), value));
    }
    if !resolved.is_empty() {
        return Err(VerificationError::Disclosure);
    }
    Ok(disclosed)
}

/// Deepest nesting a disclosed value may reach. It is the recursion limit of
/// the strict JSON parser that reads the value, so it never refuses a value the
/// parser accepted.
const DISCLOSURE_MAX_DEPTH: usize = 128;
/// Most JSON values and digests the generic resolver may visit. Every visited
/// value occupies at least one decoded byte of some disclosure, and each
/// digest set holds at most 64 digests, so this bound refuses nothing the
/// per-disclosure byte ceiling admits.
const DISCLOSURE_MAX_NODES: usize = (MAX_DISCLOSURES + 1) * MAX_DISCLOSURE_BYTES;

/// One presented disclosure, read under the Evidence issuance profile.
struct PresentedDisclosure {
    /// The digest the signed sets commit to.
    digest: String,
    name: String,
}

/// Read one presented disclosure as the issuer writes it: a JSON array of a
/// salt, a name and a value, with a salt inside the salt window and a value
/// that carries no selective-disclosure marker. The generic resolver would read
/// such a marker as one more level of selective disclosure, which this profile
/// does not issue.
fn read_presented_disclosure(disclosure: &str) -> Result<PresentedDisclosure, VerificationError> {
    if disclosure.len() > MAX_DISCLOSURE_BYTES {
        return Err(VerificationError::Disclosure);
    }
    let decoded = decode_bounded(
        disclosure,
        MAX_DISCLOSURE_BYTES,
        VerificationError::Disclosure,
    )?;
    let strict = parse_json_strict(&decoded).map_err(|_| VerificationError::Disclosure)?;
    let Value::Array(members) = strict else {
        return Err(VerificationError::Disclosure);
    };
    let [salt, name, value] = members.as_slice() else {
        return Err(VerificationError::Disclosure);
    };
    let salt = salt.as_str().ok_or(VerificationError::Disclosure)?;
    let salt_bytes = URL_SAFE_NO_PAD
        .decode(salt)
        .map_err(|_| VerificationError::Disclosure)?;
    if salt_bytes.len() < MINIMUM_SALT_BYTES || salt_bytes.len() > MAXIMUM_SALT_BYTES {
        return Err(VerificationError::Disclosure);
    }
    let name = name.as_str().ok_or(VerificationError::Disclosure)?;
    if carries_disclosure_marker(value) {
        return Err(VerificationError::Disclosure);
    }
    Ok(PresentedDisclosure {
        digest: sd_hash(disclosure),
        name: name.to_owned(),
    })
}

/// Whether a JSON value holds a member named `_sd` or `...` at any depth.
fn carries_disclosure_marker(value: &Value) -> bool {
    match value {
        Value::Object(members) => members.iter().any(|(name, member)| {
            matches!(name.as_str(), "_sd" | "...") || carries_disclosure_marker(member)
        }),
        Value::Array(items) => items.iter().any(carries_disclosure_marker),
        _ => false,
    }
}

/// The name of one field of a structured value: bounded, free of control
/// characters, and not one of the two selective-disclosure markers.
fn structured_field_name_is_valid(name: &str) -> bool {
    !(name.is_empty()
        || name.len() > 128
        || name == "_sd"
        || name == "..."
        || name.chars().any(char::is_control))
}

/// Remove a structured value no field of which was presented, together with
/// its metadata entry, so the rebuilt payload carries no trace of the output.
fn withhold_structured_claim(
    claims: &mut Map<String, Value>,
    claim: &str,
) -> Result<(), VerificationError> {
    claims.remove(claim);
    let metadata = claims
        .get_mut("structuredValues")
        .and_then(Value::as_object_mut)
        .ok_or(VerificationError::Disclosure)?;
    metadata.remove(claim);
    if metadata.is_empty() {
        claims.remove("structuredValues");
    }
    Ok(())
}

/// The one P-256 public key a confirmation carries.
///
/// The confirmation names exactly one confirmation method and carries no
/// private material, so a body with any other member, or with a key this crate
/// would not accept, is refused rather than read past.
fn confirmed_holder_key(confirmation: &Value) -> Result<HolderPublicKey, VerificationError> {
    let Some(members) = confirmation.as_object() else {
        return Err(VerificationError::Payload);
    };
    if members.len() != 1 {
        return Err(VerificationError::Payload);
    }
    let jwk = members.get("jwk").ok_or(VerificationError::Payload)?;
    let key: HolderPublicKey =
        serde_json::from_value(jwk.clone()).map_err(|_| VerificationError::Payload)?;
    if !key.is_acceptable() {
        return Err(VerificationError::Payload);
    }
    Ok(key)
}

fn trusted_keys(jwks: &JwksDocument) -> Result<BTreeMap<String, TrustedKey>, VerificationError> {
    if jwks.keys.is_empty() || jwks.keys.len() > MAX_TRUSTED_KEYS {
        return Err(VerificationError::Key);
    }
    let mut output = BTreeMap::new();
    for value in &jwks.keys {
        let members = value.as_object().ok_or(VerificationError::Key)?;
        let exact_members = ["alg", "crv", "kid", "kty", "x", "y"]
            .into_iter()
            .collect::<BTreeSet<_>>();
        let mut key_members = members.clone();
        let x5c_leaf = match key_members.remove("x5c") {
            Some(chain) => Some(x5c_leaf(&chain).ok_or(VerificationError::Key)?),
            None => None,
        };
        if key_members
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            != exact_members
        {
            return Err(VerificationError::Key);
        }
        let serialized = serde_json::to_string(&key_members).map_err(|_| VerificationError::Key)?;
        let key = PublicJwk::parse(&serialized).map_err(|_| VerificationError::Key)?;
        let kid = key.kid.clone().ok_or(VerificationError::Key)?;
        if !key_identifier_is_thumbprint(&kid)
            || key.algorithm().ok() != Some(SigningAlgorithm::Es256)
            || key.jkt().ok().as_deref() != Some(kid.as_str())
            || output
                .insert(kid, TrustedKey { jwk: key, x5c_leaf })
                .is_some()
        {
            return Err(VerificationError::Key);
        }
    }
    Ok(output)
}

/// Validate a relying party's emergency service-key denylist.
///
/// This is public so clients can reject unusable pinned trust configuration at
/// construction rather than deferring the same failure to every verification.
/// An identifier may deliberately still appear in a cached JWKS: revocation is
/// checked first and overrides that cached key.
pub fn revoked_key_ids_are_usable(revoked_key_ids: &[String]) -> Result<(), VerificationError> {
    if revoked_key_ids.len() > MAX_TRUSTED_KEYS
        || revoked_key_ids
            .iter()
            .any(|kid| !key_identifier_is_thumbprint(kid))
        || revoked_key_ids.iter().collect::<BTreeSet<_>>().len() != revoked_key_ids.len()
    {
        return Err(VerificationError::Key);
    }
    Ok(())
}

fn validate_revocations(revoked_key_ids: &[String]) -> Result<(), VerificationError> {
    revoked_key_ids_are_usable(revoked_key_ids)
}

fn key_identifier_is_thumbprint(kid: &str) -> bool {
    kid.len() == 43
        && kid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        && URL_SAFE_NO_PAD
            .decode(kid)
            .is_ok_and(|decoded| decoded.len() == 32 && URL_SAFE_NO_PAD.encode(&decoded) == kid)
}

/// One borrowed view of the expectations policy comparison reads, whichever
/// policy document stated them.
///
/// It is a plain view struct rather than a trait or a generic parameter on
/// purpose: this crate's shape and dependency edges are checked by
/// `check-verifier-portability.sh`, and one concrete comparison over one
/// concrete view keeps the verifier free of dispatch machinery a portable
/// relying party would have to link.
///
/// The two audience-scoped members are optional because a holder-bound
/// assertion carries neither, so the same comparison reads `None` against a
/// payload that must also carry `None`.
struct EvidenceExpectations<'a> {
    subject_binding: SubjectBindingMode,
    accepted_channels: &'a [ChannelKind],
    maximum_credential_age: Option<Duration>,
    assurance_profile: AssuranceProfile,
    issued_by: &'a str,
    provided_by: &'a str,
    requirement: &'a str,
    evidence_type: &'a str,
    purpose: &'a str,
    audience: Option<&'a str>,
    request_nonce: Option<&'a str>,
    configuration_revision: &'a str,
    expected_subjects: &'a [ExpectedSubject],
    expected_outputs: &'a [ExpectedOutput],
    maximum_assertion_lifetime: Duration,
    now: DateTime<Utc>,
    clock_skew: Duration,
}

/// Compare every policy expectation after signature and schema verification.
///
/// Every mismatch, including the declared binding mode, the expected nonce,
/// the expected role-bound subject set, and the expected output contract,
/// returns the one generic policy error so verification does not reveal which
/// hidden comparison failed. The returned boolean is current validity, which
/// is reported separately from authenticity and policy conformance.
fn validate_policy(
    evidence: &Evidence,
    expectations: &EvidenceExpectations<'_>,
) -> Result<bool, VerificationError> {
    // Every response format reaches policy comparison through here, so this is
    // the one place the declared binding mode is correlated with the members
    // the assertion carries. The payload contract is a closed single object and
    // cannot express that implication.
    validate_subject_binding_shape(evidence).map_err(|_| VerificationError::Payload)?;
    // The same holds for the channel and the presented credential it implies.
    // A credential issued after the observation cannot have existed when the
    // facts were observed, so it is a chronology error rather than a mismatch.
    let channel = validate_channel_shape(evidence).map_err(|error| match error {
        ChannelShapeError::CredentialIssuedAfterObservation | ChannelShapeError::ObservedAt => {
            VerificationError::Time
        }
        _ => VerificationError::Payload,
    })?;
    // The mode is compared in both directions from one expectation: a
    // holder-bound assertion never satisfies audience-scoped expectations and
    // an audience-scoped assertion never satisfies holder-bound ones.
    if evidence.schema != EVIDENCE_SCHEMA_V1
        || evidence.subject_binding != expectations.subject_binding
        || !expectations.accepted_channels.contains(&channel.kind())
        || evidence.assurance_profile != expectations.assurance_profile
        || evidence.issued_by != expectations.issued_by
        || evidence.provided_by != expectations.provided_by
        || evidence.supports_requirement != expectations.requirement
        || evidence.is_conformant_to != expectations.evidence_type
        || evidence.purpose != expectations.purpose
        || evidence.audience.as_deref() != expectations.audience
        || evidence.configuration_revision != expectations.configuration_revision
        || evidence.subjects.is_empty()
        || evidence.supported_values.is_empty()
        || evidence.request_nonce.as_deref() != expectations.request_nonce
    {
        return Err(VerificationError::Policy);
    }
    validate_expected_subjects(evidence, expectations.expected_subjects)?;
    validate_expected_outputs(evidence, expectations.expected_outputs)?;

    let issued = parse_time(&evidence.issued_at)?;
    let observed = parse_time(&evidence.observed_at)?;
    let valid_until = parse_time(&evidence.valid_until)?;
    let skew =
        chrono::Duration::from_std(expectations.clock_skew).map_err(|_| VerificationError::Time)?;
    let maximum_lifetime = chrono::Duration::from_std(expectations.maximum_assertion_lifetime)
        .map_err(|_| VerificationError::Time)?;
    let expiration_with_skew = valid_until
        .checked_add_signed(skew)
        .ok_or(VerificationError::Time)?;
    // Internal chronology and the accepted-lifetime ceiling are hard errors;
    // an internally inconsistent or over-long assertion is never acceptable.
    if issued < observed
        || valid_until <= observed
        || valid_until <= issued
        || valid_until - issued > maximum_lifetime
    {
        return Err(VerificationError::Time);
    }
    // The age bound applies to the credential the holder presented, measured
    // at the observation and never at the verification instant.
    if let (Some(maximum_age), crate::model::AssertionChannel::HolderPresented(credential)) =
        (expectations.maximum_credential_age, &channel)
    {
        let maximum_age =
            chrono::Duration::from_std(maximum_age).map_err(|_| VerificationError::Time)?;
        let credential_issued = credential
            .issued_at_instant()
            .map_err(|_| VerificationError::Time)?;
        if observed - credential_issued > maximum_age {
            return Err(VerificationError::Policy);
        }
    }
    let latest_acceptable_issue = expectations
        .now
        .checked_add_signed(skew)
        .ok_or(VerificationError::Time)?;
    let currently_valid = issued <= latest_acceptable_issue
        && observed <= latest_acceptable_issue
        && expectations.now < expiration_with_skew;
    Ok(currently_valid)
}

/// Compare the unordered set of unique expected `(role, binding)` pairs.
fn validate_expected_subjects(
    evidence: &Evidence,
    expected: &[ExpectedSubject],
) -> Result<(), VerificationError> {
    let mut expected = expected.to_vec();
    expected.sort();
    if expected.is_empty() || expected.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(VerificationError::Policy);
    }
    let mut actual = evidence
        .subjects
        .iter()
        .map(|subject| ExpectedSubject {
            role: subject.role.clone(),
            binding: subject.binding.clone(),
        })
        .collect::<Vec<_>>();
    actual.sort();
    if actual != expected {
        return Err(VerificationError::Policy);
    }
    Ok(())
}

const MAXIMUM_EXPECTED_OUTPUTS: usize = 16;
const MAXIMUM_OUTPUT_HANDLE_BYTES: usize = 128;

/// Compare the closed expected concept set, requiredness, value forms,
/// cardinalities, and collection uniqueness.
fn validate_expected_outputs(
    evidence: &Evidence,
    expected: &[ExpectedOutput],
) -> Result<(), VerificationError> {
    if expected.is_empty() || expected.len() > MAXIMUM_EXPECTED_OUTPUTS {
        return Err(VerificationError::Policy);
    }
    let mut concepts = BTreeMap::new();
    let mut handles = BTreeSet::new();
    for output in expected {
        if !output_handle_is_valid(&output.handle)
            || !handles.insert(output.handle.as_str())
            || concepts.insert(output.concept.as_str(), output).is_some()
            || !expected_form_is_valid(&output.form)
        {
            return Err(VerificationError::Policy);
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for value in &evidence.supported_values {
        let concept = value.provides_value_for.as_str();
        let Some(output) = concepts.get(concept) else {
            return Err(VerificationError::Policy);
        };
        if !seen.insert(concept) || !value_matches_form(&value.value, &output.form) {
            return Err(VerificationError::Policy);
        }
    }
    if expected
        .iter()
        .any(|output| output.required && !seen.contains(output.concept.as_str()))
    {
        return Err(VerificationError::Policy);
    }
    Ok(())
}

fn output_handle_is_valid(handle: &str) -> bool {
    let bytes = handle.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAXIMUM_OUTPUT_HANDLE_BYTES
        && bytes[0].is_ascii_lowercase()
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn expected_form_is_valid(form: &ExpectedValueForm) -> bool {
    match form {
        ExpectedValueForm::List {
            item_form,
            minimum_items,
            maximum_items,
            unique,
        } => {
            matches!(
                (item_form, unique),
                (
                    ExpectedListItemForm::String | ExpectedListItemForm::EntityReference,
                    true
                ) | (ExpectedListItemForm::LegacyAny, false)
            ) && (MINIMUM_EXPECTED_LIST_ITEMS..=MAXIMUM_EXPECTED_LIST_ITEMS).contains(minimum_items)
                && (MINIMUM_EXPECTED_LIST_ITEMS..=MAXIMUM_EXPECTED_LIST_ITEMS)
                    .contains(maximum_items)
                && minimum_items <= maximum_items
        }
        _ => true,
    }
}

fn value_matches_form(value: &crate::model::PublicValue, form: &ExpectedValueForm) -> bool {
    use crate::model::{BucketForm, PublicValue};
    match (value, form) {
        (PublicValue::Boolean(_), ExpectedValueForm::Boolean)
        | (PublicValue::Integer(_), ExpectedValueForm::Integer)
        | (PublicValue::String(_), ExpectedValueForm::String)
        | (PublicValue::EntityReference(_), ExpectedValueForm::EntityReference)
        | (PublicValue::Structured(_), ExpectedValueForm::Structured) => true,
        (PublicValue::Bucket(bucket), ExpectedValueForm::DateBucket) => {
            bucket.form == BucketForm::DateBucket
        }
        (PublicValue::Bucket(bucket), ExpectedValueForm::TimeBucket) => {
            bucket.form == BucketForm::TimeBucket
        }
        (
            PublicValue::List(items),
            ExpectedValueForm::List {
                item_form,
                minimum_items,
                maximum_items,
                unique,
            },
        ) => {
            items.len() >= *minimum_items
                && items.len() <= *maximum_items
                && items.iter().all(|item| {
                    matches!(
                        (item, item_form),
                        (
                            crate::model::ScalarOrEntityReference::String(_),
                            ExpectedListItemForm::String
                        ) | (
                            crate::model::ScalarOrEntityReference::EntityReference(_),
                            ExpectedListItemForm::EntityReference
                        ) | (_, ExpectedListItemForm::LegacyAny)
                    )
                })
                && (!*unique
                    || !items
                        .iter()
                        .enumerate()
                        .any(|(index, item)| items[..index].iter().any(|earlier| earlier == item)))
        }
        _ => false,
    }
}

fn parse_time(input: &str) -> Result<DateTime<Utc>, VerificationError> {
    DateTime::parse_from_rfc3339(input)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| VerificationError::Time)
}

fn decode_bounded(
    input: &str,
    maximum: usize,
    error: VerificationError,
) -> Result<Vec<u8>, VerificationError> {
    let decoded = URL_SAFE_NO_PAD.decode(input).map_err(|_| error)?;
    if decoded.is_empty() || decoded.len() > maximum {
        return Err(error);
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
    )]
    use std::{collections::BTreeSet, sync::Arc};

    use p256::elliptic_curve::Generate as _;
    use registry_platform_crypto::{LocalJwkSigner, PrivateJwk, SigningProvider};
    use registry_platform_sdjwt::presentation_disclosure_hash;
    use serde::Deserialize;
    use serde_json::{json, Value};

    use super::*;
    use crate::fixtures::{jwks_document, EvidenceSigner};
    use crate::model::SubjectBindingMode;
    use crate::model::{
        EvidenceObjectType, PublicValue, StructuredValue, StructuredValueForm, SubjectBinding,
        SupportedValue,
    };

    pub(super) const KEY_ID: &str = "_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo";
    const RETIRED_KEY_ID: &str = "xx0BcA-wMohw8atYDJOe6peGModklG2wRHBlXHMvl0M";
    pub(super) const PRIVATE_JWK: &str = r#"{"kty":"EC","crv":"P-256","d":"MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4","x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4","y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU","alg":"ES256","kid":"_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo"}"#;
    /// A P-384 key the crypto crate can sign with and the Evidence response
    /// contract must still refuse.
    const P384_PRIVATE_JWK: &str = r#"{"kty":"EC","crv":"P-384","d":"mqEbC1fsX1XaMKD1_72-SyYZsDBSQycS8d0Oh6s7X9B2vmRS26yh8SKBBycRccTM","x":"SMwlaZvaVs0WiMZo4LXK3zrB14V8lRMIfqyPSSBIiyGEqMHQcBD2_jWMO4U3vnRI","y":"VOuWyPJGkfOjpQ71Ww3T63f1Hxoo1rxFeRdEduVXaYT-YtKL3s7lr6eVJdQnTh3s","alg":"ES384","kid":"dnpdD12NrqQSXYbHqJA2W5lOmmbqzugaQh5zCpEURa0"}"#;
    pub(super) const RETIRED_PRIVATE_JWK: &str = r#"{"kty":"EC","crv":"P-256","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU","alg":"ES256","kid":"xx0BcA-wMohw8atYDJOe6peGModklG2wRHBlXHMvl0M"}"#;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ExternalVectorFixture {
        fixture: String,
        synthetic_only: bool,
        compatibility_claim: String,
        purpose: String,
        issuer_public_jwk: PublicJwk,
        vectors: Vec<ExternalVector>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ExternalVector {
        id: String,
        standard: String,
        provenance: ExternalVectorProvenance,
        serialized: String,
        expected: ExternalVectorExpected,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct ExternalVectorProvenance {
        source: String,
        revision: String,
        location: String,
        derivation: String,
        serialized_sha256: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct ExternalVectorExpected {
        protected_typ: String,
        issuer: String,
        #[serde(default)]
        vct: Option<String>,
        disclosure_names: Vec<String>,
        evidence_profile_rejection: String,
    }

    #[derive(Debug, Eq, PartialEq)]
    struct ExternalPresentation {
        protected_typ: String,
        issuer: String,
        vct: Option<String>,
        disclosure_names: Vec<String>,
    }

    fn verify_external_presentation(
        serialized: &str,
        public_key: &PublicJwk,
    ) -> Result<ExternalPresentation, &'static str> {
        let without_trailing_tilde = serialized
            .strip_suffix('~')
            .ok_or("presentation lacks the no-KB-JWT trailing tilde")?;
        let mut presentation_parts = without_trailing_tilde.split('~');
        let jwt = presentation_parts.next().ok_or("issuer JWT is absent")?;
        let disclosures = presentation_parts.collect::<Vec<_>>();
        if disclosures.is_empty() || disclosures.iter().any(|value| value.is_empty()) {
            return Err("presentation disclosures are absent or empty");
        }

        let jwt_parts = jwt.split('.').collect::<Vec<_>>();
        let [protected, payload, encoded_signature] = jwt_parts.as_slice() else {
            return Err("issuer JWT is not compact JWS");
        };
        let header_bytes = URL_SAFE_NO_PAD
            .decode(protected)
            .map_err(|_| "protected header is not base64url")?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| "payload is not base64url")?;
        let signature = URL_SAFE_NO_PAD
            .decode(encoded_signature)
            .map_err(|_| "signature is not base64url")?;
        let header = parse_json_strict(&header_bytes).map_err(|_| "header is not strict JSON")?;
        let payload_value =
            parse_json_strict(&payload_bytes).map_err(|_| "payload is not strict JSON")?;
        if header.get("alg").and_then(Value::as_str) != Some("ES256") {
            return Err("external vector is not ES256");
        }
        verify(
            format!("{protected}.{payload}").as_bytes(),
            &signature,
            public_key,
        )
        .map_err(|_| "external ES256 signature does not verify")?;

        let payload = payload_value
            .as_object()
            .ok_or("external payload is not an object")?;
        if payload.get("_sd_alg").and_then(Value::as_str) != Some("sha-256") {
            return Err("external vector does not select sha-256 disclosures");
        }
        let mut embedded_digests = BTreeSet::new();
        collect_external_sd_digests(&payload_value, &mut embedded_digests);
        let mut disclosure_names = Vec::with_capacity(disclosures.len());
        for disclosure in disclosures {
            let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(disclosure.as_bytes()));
            if !embedded_digests.contains(&digest) {
                return Err("presented disclosure digest is not signed");
            }
            let disclosure_bytes = URL_SAFE_NO_PAD
                .decode(disclosure)
                .map_err(|_| "disclosure is not base64url")?;
            let disclosure_value = parse_json_strict(&disclosure_bytes)
                .map_err(|_| "disclosure is not strict JSON")?;
            let disclosure_array = disclosure_value
                .as_array()
                .filter(|members| members.len() == 3)
                .ok_or("disclosure is not a property disclosure")?;
            disclosure_names.push(
                disclosure_array[1]
                    .as_str()
                    .ok_or("disclosure name is not a string")?
                    .to_owned(),
            );
        }

        Ok(ExternalPresentation {
            protected_typ: header
                .get("typ")
                .and_then(Value::as_str)
                .ok_or("protected typ is absent")?
                .to_owned(),
            issuer: payload
                .get("iss")
                .and_then(Value::as_str)
                .ok_or("issuer is absent")?
                .to_owned(),
            vct: payload
                .get("vct")
                .and_then(Value::as_str)
                .map(str::to_owned),
            disclosure_names,
        })
    }

    fn collect_external_sd_digests(value: &Value, output: &mut BTreeSet<String>) {
        match value {
            Value::Object(members) => {
                if members.len() == 1 {
                    if let Some(digest) = members.get("...").and_then(Value::as_str) {
                        output.insert(digest.to_owned());
                    }
                }
                if let Some(digests) = members.get("_sd").and_then(Value::as_array) {
                    output.extend(digests.iter().filter_map(Value::as_str).map(str::to_owned));
                }
                for member in members.values() {
                    collect_external_sd_digests(member, output);
                }
            }
            Value::Array(members) => {
                for member in members {
                    collect_external_sd_digests(member, output);
                }
            }
            _ => {}
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn mutate_external_signature(serialized: &str) -> String {
        let mut presentation_parts = serialized
            .strip_suffix('~')
            .expect("fixture has trailing tilde")
            .split('~')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let mut jwt_parts = presentation_parts[0]
            .split('.')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let mut signature = URL_SAFE_NO_PAD
            .decode(&jwt_parts[2])
            .expect("fixture signature decodes");
        signature[0] ^= 1;
        jwt_parts[2] = URL_SAFE_NO_PAD.encode(signature);
        presentation_parts[0] = jwt_parts.join(".");
        format!("{}~", presentation_parts.join("~"))
    }

    fn mutate_first_external_disclosure(serialized: &str) -> String {
        let mut parts = serialized
            .strip_suffix('~')
            .expect("fixture has trailing tilde")
            .split('~')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let disclosure = parts.get_mut(1).expect("fixture has a disclosure");
        let last = disclosure.pop().expect("fixture disclosure is nonempty");
        disclosure.push(if last == 'A' { 'B' } else { 'A' });
        format!("{}~", parts.join("~"))
    }

    async fn sign_with_protected_header(
        private_jwk: &str,
        protected_header: Value,
        evidence: &Evidence,
    ) -> (Vec<u8>, PublicJwk) {
        sign_payload_bytes(
            private_jwk,
            protected_header,
            &serde_json::to_vec(evidence).expect("Evidence serializes"),
        )
        .await
    }

    async fn sign_payload_bytes(
        private_jwk: &str,
        protected_header: Value,
        payload_bytes: &[u8],
    ) -> (Vec<u8>, PublicJwk) {
        let private = PrivateJwk::parse(private_jwk).expect("test key parses");
        let signer = LocalJwkSigner::new(private).expect("test signer builds");
        let protected = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&protected_header).expect("protected header serializes"));
        let payload = URL_SAFE_NO_PAD.encode(payload_bytes);
        let signing_input = format!("{protected}.{payload}");
        let signature = signer
            .sign(signing_input.as_bytes())
            .await
            .expect("test JWS signs");
        let jws = FlattenedJws {
            protected,
            payload,
            signature: URL_SAFE_NO_PAD.encode(signature),
        };
        (
            serde_json::to_vec(&jws).expect("JWS serializes"),
            signer.public_jwk(),
        )
    }

    /// Sign one flattened JWS over caller-supplied protected-header and payload
    /// bytes, so a test can present a segment no serializer would produce, such
    /// as one padded past a byte ceiling, while the signature stays authentic
    /// over exactly those bytes.
    async fn sign_flattened_protected_bytes(
        protected_bytes: &[u8],
        payload_bytes: &[u8],
    ) -> (Vec<u8>, PublicJwk) {
        let private = PrivateJwk::parse(PRIVATE_JWK).expect("key parses");
        let signer = LocalJwkSigner::new(private).expect("signer builds");
        let protected = URL_SAFE_NO_PAD.encode(protected_bytes);
        let payload = URL_SAFE_NO_PAD.encode(payload_bytes);
        let signature = signer
            .sign(format!("{protected}.{payload}").as_bytes())
            .await
            .expect("test JWS signs");
        let jws = FlattenedJws {
            protected,
            payload,
            signature: URL_SAFE_NO_PAD.encode(signature),
        };
        (
            serde_json::to_vec(&jws).expect("JWS serializes"),
            signer.public_jwk(),
        )
    }

    const FIXTURE_NONCE: &str = "r1N1mq48U3PpZ5keuZEgmA5KMC2KDrF1hT6640koy6I";

    pub(super) fn fixture_evidence() -> Evidence {
        Evidence {
            schema: EVIDENCE_SCHEMA_V1.to_string(),
            assurance_profile: AssuranceProfile::EvidenceGrade,
            subject_binding: SubjectBindingMode::AudienceScoped,
            channel: ChannelKind::Source,
            presented_credential: None,
            request_nonce: Some(FIXTURE_NONCE.to_string()),
            id: "urn:ulid:01K1EXAMPLE0000000000000000".to_string(),
            evidence_type_name: EvidenceObjectType::Evidence,
            supports_requirement: "urn:example:requirement:v1".to_string(),
            is_conformant_to: "urn:example:type:v1".to_string(),
            issued_by: "urn:example:issuer".to_string(),
            provided_by: "urn:example:provider".to_string(),
            issued_at: "2026-08-02T00:00:00Z".to_string(),
            observed_at: "2026-08-02T00:00:00Z".to_string(),
            valid_until: "2026-08-03T00:00:00Z".to_string(),
            purpose: "casework".to_string(),
            audience: Some("urn:example:audience".to_string()),
            configuration_revision: format!("sha256:{}", "0".repeat(64)),
            subjects: vec![SubjectBinding {
                role: "subject".to_string(),
                binding: format!("urn:evidence:subject:v1_{}", "A".repeat(43)),
            }],
            supported_values: vec![SupportedValue {
                provides_value_for: "urn:example:concept".to_string(),
                value: PublicValue::Boolean(false),
            }],
        }
    }

    async fn signed_evidence(
        evidence: Evidence,
        now: DateTime<Utc>,
    ) -> (Vec<u8>, JwksDocument, EvidenceVerificationPolicy) {
        let private = PrivateJwk::parse(PRIVATE_JWK).expect("key parses");
        let provider: Arc<dyn SigningProvider> =
            Arc::new(LocalJwkSigner::new(private).expect("signer builds"));
        let signer = EvidenceSigner::initialize(provider, KEY_ID)
            .await
            .expect("signer initializes");
        let jws = signer.sign_json(&evidence).await.expect("evidence signs");
        let serialized = serde_json::to_vec(&jws).expect("JWS serializes");
        let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        let policy = policy_for(&evidence, now);
        (serialized, jwks, policy)
    }

    /// Build expectations equal to one known evidence value. Production
    /// relying parties obtain these from independent trusted state; the test
    /// simulates that state from the fixture it controls.
    pub(super) fn policy_for(
        evidence: &Evidence,
        now: DateTime<Utc>,
    ) -> EvidenceVerificationPolicy {
        EvidenceVerificationPolicy::from_accepted_transaction(
            evidence,
            evidence.request_nonce.as_deref().expect("audience-scoped"),
            48 * 60 * 60,
            now,
            30,
        )
        .expect("the fixture policy states bounds the contract allows")
    }

    fn holder_presented_evidence(credential_issued_at: &str) -> Evidence {
        use crate::model::{AssertionChannel, PresentedCredential, SubjectLinkMode};
        let credential = PresentedCredential::new(
            "national-id",
            "https://issuer.example",
            "https://credentials.example/identity",
            credential_issued_at.parse().expect("time parses"),
            SubjectLinkMode::AttributeMatch,
        )
        .expect("credential members are in contract");
        let (channel, presented_credential) =
            AssertionChannel::HolderPresented(credential).into_members();
        Evidence {
            channel,
            presented_credential,
            ..fixture_evidence()
        }
    }

    const FIXTURE_NOW: &str = "2026-08-02T12:00:00Z";

    fn fixture_now() -> DateTime<Utc> {
        FIXTURE_NOW.parse().expect("time parses")
    }

    /// A holder-presented assertion round-trips through signing and
    /// verification once the consumer names the channel, and is refused under
    /// the default expectations, which accept `source` only.
    #[tokio::test]
    async fn a_holder_presented_assertion_verifies_only_where_the_channel_is_accepted() {
        let (jws, jwks, policy) = signed_evidence(
            holder_presented_evidence("2026-07-01T00:00:00Z"),
            fixture_now(),
        )
        .await;
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy).map(|_| ()),
            Err(VerificationError::Policy),
            "the default expectations accept source only"
        );

        let accepting = policy
            .with_accepted_channels(vec![ChannelKind::Source, ChannelKind::HolderPresented])
            .expect("a non-empty unique list");
        let verified =
            verify_flattened_jws(&jws, &jwks, &accepting).expect("accepted channel verifies");
        assert_eq!(verified.channel, ChannelKind::HolderPresented);
        let credential = verified.presented_credential.expect("credential member");
        assert_eq!(credential.trust_entry, "national-id");
        assert_eq!(credential.issued_at, "2026-07-01T00:00:00Z");
    }

    #[tokio::test]
    async fn a_source_assertion_is_refused_where_only_holder_presented_is_accepted() {
        let (jws, jwks, policy) = signed_fixture().await;
        let policy = policy
            .with_accepted_channels(vec![ChannelKind::HolderPresented])
            .expect("a non-empty unique list");
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy).map(|_| ()),
            Err(VerificationError::Policy)
        );
    }

    #[tokio::test]
    async fn a_credential_issued_after_the_observation_is_always_refused() {
        let (jws, jwks, policy) = signed_evidence(
            holder_presented_evidence("2026-08-02T00:00:01Z"),
            fixture_now(),
        )
        .await;
        let policy = policy
            .with_accepted_channels(vec![ChannelKind::HolderPresented])
            .expect("channel list");
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy).map(|_| ()),
            Err(VerificationError::Time)
        );
    }

    #[tokio::test]
    async fn a_channel_and_its_presented_credential_must_agree() {
        let accepted = |policy: EvidenceVerificationPolicy| {
            policy
                .with_accepted_channels(vec![ChannelKind::Source, ChannelKind::HolderPresented])
                .expect("channel list")
        };
        let mut missing = holder_presented_evidence("2026-07-01T00:00:00Z");
        missing.presented_credential = None;
        let (jws, jwks, policy) = signed_evidence(missing, fixture_now()).await;
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &accepted(policy)).map(|_| ()),
            Err(VerificationError::Payload)
        );

        let mut stray = holder_presented_evidence("2026-07-01T00:00:00Z");
        stray.channel = ChannelKind::Source;
        let (jws, jwks, policy) = signed_evidence(stray, fixture_now()).await;
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &accepted(policy)).map(|_| ()),
            Err(VerificationError::Payload)
        );
    }

    /// The age bound is `observedAt` minus the credential's own issue time and
    /// applies to holder-presented assertions only.
    #[tokio::test]
    async fn the_maximum_credential_age_bounds_a_holder_presented_assertion_only() {
        const DAY: u64 = 24 * 60 * 60;
        // Observed 2026-08-02T00:00:00Z; the credential is 32 days older.
        let (jws, jwks, policy) = signed_evidence(
            holder_presented_evidence("2026-07-01T00:00:00Z"),
            fixture_now(),
        )
        .await;
        let policy = policy
            .with_accepted_channels(vec![ChannelKind::Source, ChannelKind::HolderPresented])
            .expect("channel list");
        let too_tight = policy
            .clone()
            .with_maximum_credential_age_seconds(31 * DAY)
            .expect("in bounds");
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &too_tight).map(|_| ()),
            Err(VerificationError::Policy)
        );
        let exact = policy
            .clone()
            .with_maximum_credential_age_seconds(32 * DAY)
            .expect("in bounds");
        assert!(verify_flattened_jws(&jws, &jwks, &exact).is_ok());

        let (source_jws, source_jwks, source_policy) = signed_fixture().await;
        let source_policy = source_policy
            .with_maximum_credential_age_seconds(1)
            .expect("in bounds");
        assert!(verify_flattened_jws(&source_jws, &source_jwks, &source_policy).is_ok());
    }

    #[test]
    fn the_policy_documents_default_to_source_only_and_bound_the_credential_age() {
        let base = || {
            let mut value = serde_json::to_value(policy_document_with_time_bounds(3600, 0))
                .expect("document serializes");
            value
                .as_object_mut()
                .expect("object")
                .remove("acceptedChannels");
            value
        };
        let absent: EvidenceVerificationPolicyDocument =
            serde_json::from_value(base()).expect("absence is allowed");
        assert_eq!(absent.accepted_channels, vec![ChannelKind::Source]);
        assert_eq!(absent.maximum_credential_age_seconds, None);
        assert!(
            serde_json::to_value(&absent)
                .expect("serializes")
                .get("acceptedChannels")
                .is_none(),
            "the default is not written back"
        );

        let parse = |members: Value| {
            let mut value = base();
            value
                .as_object_mut()
                .expect("object")
                .extend(members.as_object().expect("object").clone());
            serde_json::from_value::<EvidenceVerificationPolicyDocument>(value)
                .map_err(|_| ())
                .and_then(|document| document.try_into_policy(fixture_now()).map_err(|_| ()))
        };
        let both = parse(serde_json::json!({
            "acceptedChannels": ["source", "holder-presented"],
            "maximumCredentialAgeSeconds": 3600
        }))
        .expect("both channels with a bound");
        assert_eq!(
            both.accepted_channels,
            vec![ChannelKind::Source, ChannelKind::HolderPresented]
        );
        assert_eq!(
            both.maximum_credential_age(),
            Some(Duration::from_secs(3600))
        );

        for refused in [
            serde_json::json!({"acceptedChannels": []}),
            serde_json::json!({"acceptedChannels": ["source", "source"]}),
            serde_json::json!({"acceptedChannels": ["wallet"]}),
            serde_json::json!({"maximumCredentialAgeSeconds": 0}),
            serde_json::json!({"maximumCredentialAgeSeconds": MAXIMUM_CREDENTIAL_AGE_SECONDS + 1}),
        ] {
            assert!(parse(refused.clone()).is_err(), "{refused} must be refused");
        }
    }

    async fn signed_fixture() -> (Vec<u8>, JwksDocument, EvidenceVerificationPolicy) {
        signed_evidence(
            fixture_evidence(),
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        )
        .await
    }

    #[test]
    fn external_rfc9901_and_draft18_vectors_verify_shared_cryptography_and_preserve_profile_boundary(
    ) {
        let fixture: ExternalVectorFixture = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/fixtures/conformance/external-sd-jwt-vectors.yaml"
        ))
        .expect("external vector fixture parses");
        assert_eq!(
            fixture.fixture,
            "registry.evidence.external-sd-jwt-vectors/v1"
        );
        assert!(fixture.synthetic_only);
        assert_eq!(fixture.compatibility_claim, "none");
        assert!(fixture.purpose.contains("shared ES256 and RFC 9901"));
        assert_eq!(fixture.vectors.len(), 2);

        let mut evidence_jwk = fixture.issuer_public_jwk.clone();
        evidence_jwk.kid = Some(
            evidence_jwk
                .jkt()
                .expect("external key thumbprint computes"),
        );
        let evidence_jwks = jwks_document(evidence_jwk, []).expect("strict Evidence JWKS builds");
        let evidence_policy = policy_for(
            &fixture_evidence(),
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        );

        for vector in &fixture.vectors {
            let (expected_standard, expected_source, expected_revision, expected_sha256) =
                match vector.id.as_str() {
                    "rfc-9901-section-5-single-disclosure" => (
                        "RFC 9901",
                        "https://www.rfc-editor.org/rfc/rfc9901.txt",
                        "RFC 9901, November 2025",
                        "ded07ccce2201ac557def085e1f514f2669e1274914c33efdd7459a04bae50f2",
                    ),
                    "sd-jwt-vc-draft-18-figure-10" => (
                        "draft-ietf-oauth-sd-jwt-vc-18",
                        "https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-18.txt",
                        "draft-ietf-oauth-sd-jwt-vc-18; oauth-wg tag commit 69e50ea623367c212c12c680e35e256b640b5f6b",
                        "d76ee28606ccc124fb90567f2511ddd5f2cddf2ee3f2ff7eeebfa51b3e759ad2",
                    ),
                    other => panic!("unexpected external vector {other}"),
                };
            assert_eq!(vector.standard, expected_standard);
            assert_eq!(vector.provenance.source, expected_source);
            assert_eq!(vector.provenance.revision, expected_revision);
            assert!(!vector.provenance.location.is_empty());
            assert!(!vector.provenance.derivation.is_empty());
            assert_eq!(vector.provenance.serialized_sha256, expected_sha256);
            assert_eq!(sha256_hex(vector.serialized.as_bytes()), expected_sha256);

            let verified =
                verify_external_presentation(&vector.serialized, &fixture.issuer_public_jwk)
                    .expect("authoritative external vector verifies");
            assert_eq!(
                verified,
                ExternalPresentation {
                    protected_typ: vector.expected.protected_typ.clone(),
                    issuer: vector.expected.issuer.clone(),
                    vct: vector.expected.vct.clone(),
                    disclosure_names: vector.expected.disclosure_names.clone(),
                }
            );

            assert!(verify_external_presentation(
                &mutate_external_signature(&vector.serialized),
                &fixture.issuer_public_jwk,
            )
            .is_err());
            assert!(verify_external_presentation(
                &mutate_first_external_disclosure(&vector.serialized),
                &fixture.issuer_public_jwk,
            )
            .is_err());

            assert_eq!(
                vector.expected.evidence_profile_rejection,
                "protected-header"
            );
            assert_eq!(
                verify_sd_jwt_vc(
                    vector.serialized.as_bytes(),
                    &evidence_jwks,
                    &evidence_policy,
                ),
                Err(VerificationError::ProtectedHeader),
                "external standards vectors must not silently widen the Evidence profile",
            );
        }
    }

    #[test]
    fn verifier_requires_canonical_sha256_thumbprint_encoding() {
        assert!(key_identifier_is_thumbprint(&"A".repeat(43)));
        assert!(!key_identifier_is_thumbprint(&format!(
            "{}B",
            "A".repeat(42)
        )));
    }

    /// A key identifier that carries a thumbprint's length without being a
    /// canonical RFC 7638 encoding is refused on every path that reads one:
    /// the presented protected header, the pinned trusted key set, and the
    /// revoked-key denylist.
    #[tokio::test]
    async fn non_canonical_key_identifiers_are_refused_on_every_path() {
        // Forty-three base64url characters that decode to thirty-two bytes
        // whose re-encoding is not the identifier itself.
        let non_canonical = format!("{}B", "A".repeat(42));
        assert!(!key_identifier_is_thumbprint(&non_canonical));

        let evidence = fixture_evidence();
        let now: DateTime<Utc> = "2026-08-02T12:00:00Z".parse().expect("time parses");
        let policy = policy_for(&evidence, now);
        let payload = serde_json::to_vec(&evidence).expect("evidence serializes");

        // Presented header: the header pin refuses the identifier before any
        // key is looked up.
        let header = json!({
            "alg": "ES256",
            "kid": non_canonical,
            "typ": EVIDENCE_JWS_TYP,
            "cty": EVIDENCE_JWS_CTY
        });
        let (jws, public) = sign_payload_bytes(PRIVATE_JWK, header, &payload).await;
        let jwks = jwks_document(public, []).expect("JWKS builds");
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::ProtectedHeader)
        );

        // Pinned trust: a key set entry whose own kid is not canonical is
        // refused rather than matched.
        let header = json!({
            "alg": "ES256",
            "kid": KEY_ID,
            "typ": EVIDENCE_JWS_TYP,
            "cty": EVIDENCE_JWS_CTY
        });
        let (jws, public) = sign_payload_bytes(PRIVATE_JWK, header, &payload).await;
        let mut jwks = jwks_document(public, []).expect("JWKS builds");
        jwks.keys[0]["kid"] = Value::String(non_canonical.clone());
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::Key)
        );

        // Denylist: a revoked-key list carrying the same identifier is refused
        // before verification reads the response.
        let mut revoked = policy.clone();
        revoked.revoked_key_ids = vec![non_canonical];
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &revoked),
            Err(VerificationError::Key)
        );
    }

    /// The byte ceilings on a stored flattened JWS. Every sibling here is a
    /// fully signed, otherwise-valid response whose padding is JSON
    /// whitespace, so each refusal isolates exactly one bound: the decoded
    /// protected header, the decoded payload, the decoded signature segment,
    /// and the serialized response as a whole.
    #[tokio::test]
    async fn verifier_refuses_serializations_past_the_byte_ceilings() {
        let evidence = fixture_evidence();
        let payload = serde_json::to_vec(&evidence).expect("evidence serializes");
        let now: DateTime<Utc> = "2026-08-02T12:00:00Z".parse().expect("time parses");
        let policy = policy_for(&evidence, now);
        let header = json!({
            "alg": "ES256",
            "kid": KEY_ID,
            "typ": EVIDENCE_JWS_TYP,
            "cty": EVIDENCE_JWS_CTY
        });
        let header_bytes = serde_json::to_vec(&header).expect("header serializes");
        let jwks = jwks_document(fixture_signer().await.public_jwk(), []).expect("JWKS builds");

        // A payload exactly at MAX_PAYLOAD_BYTES still verifies...
        let padded = [
            payload.clone(),
            vec![b' '; MAX_PAYLOAD_BYTES - payload.len()],
        ]
        .concat();
        let (jws, _) = sign_flattened_protected_bytes(&header_bytes, &padded).await;
        assert!(verify_flattened_jws(&jws, &jwks, &policy).is_ok());

        // ...and one byte over the same ceiling is refused on the segment's
        // size alone, before the payload is parsed or compared to the
        // published contract.
        let over = [padded, vec![b' ']].concat();
        let (jws, _) = sign_flattened_protected_bytes(&header_bytes, &over).await;
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::Payload)
        );

        // The protected header carries the same pair of bounds.
        let padded_header = [
            header_bytes.clone(),
            vec![b' '; MAX_PROTECTED_BYTES - header_bytes.len()],
        ]
        .concat();
        let (jws, _) = sign_flattened_protected_bytes(&padded_header, &payload).await;
        assert!(verify_flattened_jws(&jws, &jwks, &policy).is_ok());

        let over_header = [padded_header, vec![b' ']].concat();
        let (jws, _) = sign_flattened_protected_bytes(&over_header, &payload).await;
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::ProtectedHeader)
        );

        // A signature segment decoded past its ceiling is refused on its size
        // alone, before the signature it carries is verified.
        let (jws, _) = sign_flattened_protected_bytes(&header_bytes, &payload).await;
        let mut value: Value = serde_json::from_slice(&jws).expect("JWS parses");
        let signature = URL_SAFE_NO_PAD
            .decode(value["signature"].as_str().expect("signature segment"))
            .expect("signature decodes");
        value["signature"] = Value::String(
            URL_SAFE_NO_PAD.encode([signature, vec![0u8; MAX_PROTECTED_BYTES]].concat()),
        );
        let oversized = serde_json::to_vec(&value).expect("JWS serializes");
        assert_eq!(
            verify_flattened_jws(&oversized, &jwks, &policy),
            Err(VerificationError::Signature)
        );

        // A whole serialization past MAX_JWS_BYTES is refused by the
        // whole-response ceiling before any segment is read: the same
        // oversized-payload construction that drew a Payload refusal above now
        // draws MalformedJws, because the response exceeds the total ceiling.
        let huge = [payload.clone(), vec![b' '; 200_000]].concat();
        let (jws, _) = sign_flattened_protected_bytes(&header_bytes, &huge).await;
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::MalformedJws)
        );
    }

    #[tokio::test]
    async fn signed_false_round_trips_and_verifies() {
        let (jws, jwks, policy) = signed_fixture().await;
        let evidence = verify_flattened_jws(&jws, &jwks, &policy).expect("JWS verifies");
        assert_eq!(
            evidence.supported_values[0].value,
            PublicValue::Boolean(false)
        );
    }

    #[tokio::test]
    async fn authentic_local_assertions_fail_deployable_assurance_expectations() {
        let mut local = fixture_evidence();
        local.assurance_profile = AssuranceProfile::Local;
        let (jws, jwks, mut strict_policy) = signed_evidence(
            local.clone(),
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        )
        .await;
        strict_policy.assurance_profile = AssuranceProfile::Production;
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &strict_policy),
            Err(VerificationError::Policy)
        );

        let signer = fixture_signer().await;
        let input = crate::sdjwt_vc::issuance_input(&local, None, &BTreeMap::new())
            .expect("local evidence maps");
        let serialized = signer
            .sign_sd_jwt_vc(input)
            .await
            .expect("local SD-JWT VC serializes");
        let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        assert_eq!(
            verify_sd_jwt_vc(serialized.as_bytes(), &jwks, &strict_policy),
            Err(VerificationError::Policy)
        );
    }

    #[tokio::test]
    async fn signed_payload_must_satisfy_the_complete_evidence_schema() {
        let mut cases = Vec::new();

        let mut invalid_id = fixture_evidence();
        invalid_id.id = "not a URI".to_owned();
        cases.push(invalid_id);

        let mut invalid_role = fixture_evidence();
        invalid_role.subjects[0].role = "Uppercase".to_owned();
        cases.push(invalid_role);

        let mut invalid_binding = fixture_evidence();
        invalid_binding.subjects[0].binding = "raw-subject-identifier".to_owned();
        cases.push(invalid_binding);

        let mut invalid_concept = fixture_evidence();
        invalid_concept.supported_values[0].provides_value_for = "not a URI".to_owned();
        cases.push(invalid_concept);

        let mut empty_public_string = fixture_evidence();
        empty_public_string.supported_values[0].value = PublicValue::String(String::new());
        cases.push(empty_public_string);

        let mut excessive_subjects = fixture_evidence();
        excessive_subjects.subjects = (0..9)
            .map(|index| SubjectBinding {
                role: format!("subject-{index}"),
                binding: format!("urn:evidence:subject:v1_{}", "A".repeat(43)),
            })
            .collect();
        cases.push(excessive_subjects);

        for evidence in cases {
            let (jws, jwks, policy) = signed_evidence(
                evidence,
                "2026-08-02T12:00:00Z".parse().expect("time parses"),
            )
            .await;
            assert_eq!(
                verify_flattened_jws(&jws, &jwks, &policy),
                Err(VerificationError::Payload)
            );
        }
    }

    #[tokio::test]
    async fn signed_schema_integer_lexical_forms_verify_without_type_loss() {
        let base = serde_json::to_string(&fixture_evidence()).expect("Evidence serializes");
        assert_eq!(base.matches("\"value\":false").count(), 1);
        let header = json!({
            "alg": "ES256",
            "kid": KEY_ID,
            "typ": EVIDENCE_JWS_TYP,
            "cty": EVIDENCE_JWS_CTY
        });
        let (_, _, mut policy) = signed_fixture().await;
        policy.expected_outputs[0].form = ExpectedValueForm::Integer;

        for number in ["1.0", "1e0"] {
            let payload = base.replace("\"value\":false", &format!("\"value\":{number}"));
            let (serialized, public) =
                sign_payload_bytes(PRIVATE_JWK, header.clone(), payload.as_bytes()).await;
            let jwks = jwks_document(public, []).expect("JWKS builds");
            let evidence = verify_flattened_jws(&serialized, &jwks, &policy)
                .expect("schema-valid integral JSON number verifies");
            assert_eq!(evidence.supported_values[0].value, PublicValue::Integer(1));
        }
    }

    #[tokio::test]
    async fn payload_and_protected_header_mutation_fail() {
        let (jws, jwks, policy) = signed_fixture().await;
        let mut value: serde_json::Value = serde_json::from_slice(&jws).expect("JWS parses");
        let payload = value["payload"].as_str().expect("payload").to_string();
        value["payload"] = Value::String(format!("A{}", &payload[1..]));
        assert!(matches!(
            verify_flattened_jws(
                &serde_json::to_vec(&value).expect("serializes"),
                &jwks,
                &policy
            ),
            Err(VerificationError::Signature)
        ));

        let (jws, jwks, policy) = signed_fixture().await;
        let mut value: serde_json::Value = serde_json::from_slice(&jws).expect("JWS parses");
        let protected = value["protected"].as_str().expect("protected").to_string();
        value["protected"] = Value::String(format!("A{}", &protected[1..]));
        assert!(verify_flattened_jws(
            &serde_json::to_vec(&value).expect("serializes"),
            &jwks,
            &policy
        )
        .is_err());
    }

    #[tokio::test]
    async fn duplicate_jws_members_and_unknown_kid_are_rejected() {
        let (jws, mut jwks, policy) = signed_fixture().await;
        let value: serde_json::Value = serde_json::from_slice(&jws).expect("JWS parses");
        let duplicate = format!(
            "{{\"protected\":{},\"protected\":{},\"payload\":{},\"signature\":{}}}",
            value["protected"], value["protected"], value["payload"], value["signature"]
        );
        assert_eq!(
            verify_flattened_jws(duplicate.as_bytes(), &jwks, &policy),
            Err(VerificationError::MalformedJws)
        );
        jwks.keys.clear();
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::Key)
        );
    }

    #[tokio::test]
    async fn signature_never_substitutes_for_provider_and_issuer_trust_policy() {
        let (jws, jwks, policy) = signed_fixture().await;
        let mut untrusted_provider = policy.clone();
        untrusted_provider.provided_by = "urn:example:untrusted-provider".to_owned();
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &untrusted_provider),
            Err(VerificationError::Policy)
        );

        let mut untrusted_issuer = policy;
        untrusted_issuer.issued_by = "urn:example:untrusted-issuer".to_owned();
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &untrusted_issuer),
            Err(VerificationError::Policy)
        );
    }

    #[tokio::test]
    async fn signed_chronology_and_clock_arithmetic_fail_closed() {
        let mut reversed = fixture_evidence();
        reversed.observed_at = "2026-08-02T00:01:00Z".to_owned();
        let (jws, jwks, policy) = signed_evidence(
            reversed,
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        )
        .await;
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::Time)
        );

        let mut expired_when_issued = fixture_evidence();
        expired_when_issued.issued_at = "2026-08-03T00:00:00Z".to_owned();
        expired_when_issued.valid_until = "2026-08-03T00:00:00Z".to_owned();
        let (jws, jwks, policy) = signed_evidence(
            expired_when_issued,
            "2026-08-03T00:00:00Z".parse().expect("time parses"),
        )
        .await;
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::Time)
        );

        let (jws, jwks, mut policy) = signed_fixture().await;
        policy.now = DateTime::<Utc>::MAX_UTC;
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::Time)
        );
    }

    #[tokio::test]
    async fn complete_jws_negative_fixture_is_executable() {
        let fixture: Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/fixtures/conformance/jws-cases.yaml"
        ))
        .expect("JWS fixture parses");
        let negatives = fixture["negative"]
            .as_array()
            .expect("negative cases are an array")
            .iter()
            .map(|value| value.as_str().expect("negative case is text"))
            .collect::<Vec<_>>();
        assert_eq!(
            negatives,
            [
                "mutate one protected-header byte",
                "mutate one payload byte",
                "remove signature",
                "add an unprotected header",
                "add jku, x5u, jwk, x5c, crit, or b64",
                "unknown kid",
                "revoked kid, even when the key remains in a cached JWKS",
                "algorithm mismatch",
                "signed payload violates the Evidence JSON Schema",
                "duplicate evidence object beside payload",
                "signing-provider failure",
            ]
        );

        let evidence = fixture_evidence();
        let base_header = json!({
            "alg": "ES256",
            "kid": KEY_ID,
            "typ": EVIDENCE_JWS_TYP,
            "cty": EVIDENCE_JWS_CTY
        });
        let (valid, public) =
            sign_with_protected_header(PRIVATE_JWK, base_header.clone(), &evidence).await;
        let jwks = jwks_document(public, []).expect("JWKS builds");
        let (_, _, policy) = signed_fixture().await;
        assert!(verify_flattened_jws(&valid, &jwks, &policy).is_ok());
        let mut revoked = policy.clone();
        revoked.revoked_key_ids = vec![KEY_ID.to_owned()];
        assert_eq!(
            verify_flattened_jws(&valid, &jwks, &revoked),
            Err(VerificationError::Key)
        );

        let mut missing_signature: Value = serde_json::from_slice(&valid).expect("JWS parses");
        missing_signature
            .as_object_mut()
            .expect("JWS is an object")
            .remove("signature");
        assert_eq!(
            verify_flattened_jws(
                &serde_json::to_vec(&missing_signature).expect("serializes"),
                &jwks,
                &policy
            ),
            Err(VerificationError::MalformedJws)
        );

        for extra in [
            ("header", json!({"kid": KEY_ID})),
            (
                "evidence",
                serde_json::to_value(&evidence).expect("Evidence serializes"),
            ),
        ] {
            let mut value: Value = serde_json::from_slice(&valid).expect("JWS parses");
            value
                .as_object_mut()
                .expect("JWS is an object")
                .insert(extra.0.to_owned(), extra.1);
            assert_eq!(
                verify_flattened_jws(
                    &serde_json::to_vec(&value).expect("serializes"),
                    &jwks,
                    &policy
                ),
                Err(VerificationError::MalformedJws)
            );
        }

        for (name, value) in [
            ("jku", json!("https://attacker.invalid/jwks.json")),
            ("x5u", json!("https://attacker.invalid/cert.pem")),
            ("jwk", json!({"kty": "OKP"})),
            ("x5c", json!(["certificate-canary"])),
            ("crit", json!(["exp"])),
            ("b64", json!(false)),
        ] {
            let mut header = base_header.clone();
            header
                .as_object_mut()
                .expect("header is an object")
                .insert(name.to_owned(), value);
            let (serialized, public) =
                sign_with_protected_header(PRIVATE_JWK, header, &evidence).await;
            let keys = jwks_document(public, []).expect("JWKS builds");
            assert_eq!(
                verify_flattened_jws(&serialized, &keys, &policy),
                Err(VerificationError::ProtectedHeader),
                "{name}"
            );
        }

        for (header, expected) in [
            (
                json!({
                    "alg": "ES256", "kid": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "typ": EVIDENCE_JWS_TYP,
                    "cty": EVIDENCE_JWS_CTY
                }),
                VerificationError::Key,
            ),
            (
                json!({
                    "alg": "HS256", "kid": KEY_ID, "typ": EVIDENCE_JWS_TYP,
                    "cty": EVIDENCE_JWS_CTY
                }),
                VerificationError::ProtectedHeader,
            ),
        ] {
            let (serialized, _) = sign_with_protected_header(PRIVATE_JWK, header, &evidence).await;
            assert_eq!(
                verify_flattened_jws(&serialized, &jwks, &policy),
                Err(expected)
            );
        }
    }

    #[tokio::test]
    async fn expected_nonce_must_match_and_reuse_is_not_replay_prevention() {
        let (jws, jwks, policy) = signed_fixture().await;

        // Changing the expected nonce fails with the generic policy mismatch.
        let mut wrong_expectation = policy.clone();
        wrong_expectation.request_nonce = "B".repeat(43);
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &wrong_expectation),
            Err(VerificationError::Policy)
        );

        // Changing the signed nonce fails: re-signing a mutated payload with
        // the same trusted key still mismatches the retained expectation.
        let mut mutated = fixture_evidence();
        mutated.request_nonce = Some("B".repeat(43));
        let header = json!({
            "alg": "ES256",
            "kid": KEY_ID,
            "typ": EVIDENCE_JWS_TYP,
            "cty": EVIDENCE_JWS_CTY
        });
        let (mutated_jws, public) = sign_with_protected_header(PRIVATE_JWK, header, &mutated).await;
        let mutated_jwks = jwks_document(public, []).expect("JWKS builds");
        assert_eq!(
            verify_flattened_jws(&mutated_jws, &mutated_jwks, &policy),
            Err(VerificationError::Policy)
        );

        // The runtime does not store nonces, so verifying the same stored
        // response twice with the same expectation succeeds. The nonce proves
        // correlation with the retained request, never one-time use.
        assert!(verify_flattened_jws(&jws, &jwks, &policy).is_ok());
        assert!(verify_flattened_jws(&jws, &jwks, &policy).is_ok());
    }

    #[tokio::test]
    async fn expected_subject_set_is_unordered_unique_and_exact() {
        let mut evidence = fixture_evidence();
        evidence.subjects = vec![
            SubjectBinding {
                role: "child".to_string(),
                binding: format!("urn:evidence:subject:v1_{}", "A".repeat(43)),
            },
            SubjectBinding {
                role: "candidate-parent".to_string(),
                binding: format!("urn:evidence:subject:v1_{}", "B".repeat(43)),
            },
        ];
        let (jws, jwks, policy) = signed_evidence(
            evidence,
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        )
        .await;

        // Subject order alone is non-semantic.
        let mut reordered = policy.clone();
        reordered.expected_subjects.reverse();
        assert!(verify_flattened_jws(&jws, &jwks, &reordered).is_ok());

        // Missing, extra, duplicated, substituted, and wrong-key-version
        // expectations all fail with the one generic policy mismatch.
        let mut missing = policy.clone();
        missing.expected_subjects.pop();
        let mut extra = policy.clone();
        extra.expected_subjects.push(ExpectedSubject {
            role: "witness".to_string(),
            binding: format!("urn:evidence:subject:v1_{}", "C".repeat(43)),
        });
        let mut duplicated = policy.clone();
        let first = duplicated.expected_subjects[0].clone();
        duplicated.expected_subjects.push(first);
        let mut substituted = policy.clone();
        substituted.expected_subjects[0].binding =
            format!("urn:evidence:subject:v1_{}", "D".repeat(43));
        let mut wrong_key_version = policy.clone();
        wrong_key_version.expected_subjects[0].binding = wrong_key_version.expected_subjects[0]
            .binding
            .replace(":v1_", ":v2_");
        let mut empty = policy.clone();
        empty.expected_subjects.clear();
        for broken in [
            missing,
            extra,
            duplicated,
            substituted,
            wrong_key_version,
            empty,
        ] {
            assert_eq!(
                verify_flattened_jws(&jws, &jwks, &broken),
                Err(VerificationError::Policy)
            );
        }
    }

    const DEBUG_BINDING_CANARY: &str = "verifier-debug-binding-canary-x7q";

    #[test]
    fn expected_subject_document_debug_never_carries_its_binding() {
        let subject = ExpectedSubjectDocument {
            role: "candidate-parent".to_string(),
            binding: DEBUG_BINDING_CANARY.to_string(),
        };
        let rendered = format!("{subject:?}");
        assert!(!rendered.contains(DEBUG_BINDING_CANARY), "{rendered}");
        assert!(rendered.contains("candidate-parent"), "{rendered}");
    }

    #[test]
    fn expected_subject_debug_never_carries_its_binding() {
        let subject = ExpectedSubject {
            role: "candidate-parent".to_string(),
            binding: DEBUG_BINDING_CANARY.to_string(),
        };
        let rendered = format!("{subject:?}");
        assert!(!rendered.contains(DEBUG_BINDING_CANARY), "{rendered}");
        assert!(rendered.contains("candidate-parent"), "{rendered}");
    }

    /// The policy document derives its `Debug`, so this proves the derive
    /// delegates to `ExpectedSubjectDocument`'s own redaction rather than
    /// relying on a second hand-written impl here.
    #[test]
    fn policy_document_debug_never_carries_a_subject_binding_through_derive() {
        let policy = EvidenceVerificationPolicyDocument {
            api_version: Default::default(),
            kind: Default::default(),
            expected_assurance_profile: AssuranceProfile::EvidenceGrade,
            issued_by: "urn:example:issuer".to_string(),
            provided_by: "urn:example:provider".to_string(),
            requirement: "urn:example:requirement:v1".to_string(),
            evidence_type: "urn:example:type:v1".to_string(),
            purpose: "casework".to_string(),
            audience: "urn:example:audience".to_string(),
            configuration_revision: format!("sha256:{}", "0".repeat(64)),
            request_nonce: FIXTURE_NONCE.to_string(),
            expected_subjects: vec![ExpectedSubjectDocument {
                role: "candidate-parent".to_string(),
                binding: DEBUG_BINDING_CANARY.to_string(),
            }],
            expected_outputs: Vec::new(),
            revoked_key_ids: Vec::new(),
            accepted_channels: default_accepted_channels(),
            maximum_credential_age_seconds: None,
            maximum_assertion_lifetime_seconds: 48 * 60 * 60,
            clock_skew_seconds: 30,
            credential_status: None,
        };
        let rendered = format!("{policy:?}");
        assert!(!rendered.contains(DEBUG_BINDING_CANARY), "{rendered}");
    }

    /// A valid policy document whose two contract-bounded time fields the
    /// caller sets, so a bound test states only what it is about.
    fn policy_document_with_time_bounds(
        maximum_assertion_lifetime_seconds: u64,
        clock_skew_seconds: u64,
    ) -> EvidenceVerificationPolicyDocument {
        EvidenceVerificationPolicyDocument {
            api_version: Default::default(),
            kind: Default::default(),
            expected_assurance_profile: AssuranceProfile::EvidenceGrade,
            issued_by: "urn:example:issuer".to_string(),
            provided_by: "urn:example:provider".to_string(),
            requirement: "urn:example:requirement:v1".to_string(),
            evidence_type: "urn:example:type:v1".to_string(),
            purpose: "casework".to_string(),
            audience: "urn:example:audience".to_string(),
            configuration_revision: format!("sha256:{}", "0".repeat(64)),
            request_nonce: FIXTURE_NONCE.to_string(),
            expected_subjects: Vec::new(),
            expected_outputs: Vec::new(),
            revoked_key_ids: Vec::new(),
            accepted_channels: default_accepted_channels(),
            maximum_credential_age_seconds: None,
            maximum_assertion_lifetime_seconds,
            clock_skew_seconds,
            credential_status: None,
        }
    }

    fn policy_document_with_list_bounds(
        minimum_items: usize,
        maximum_items: usize,
    ) -> EvidenceVerificationPolicyDocument {
        let mut document = policy_document_with_time_bounds(48 * 60 * 60, 30);
        document.expected_outputs.push(ExpectedOutputDocument {
            handle: "concept".to_string(),
            concept: "urn:example:concept".to_string(),
            required: true,
            form: ExpectedFormDocument::List(ExpectedListFormDocument {
                list: ExpectedListDocument {
                    items: ExpectedListItemFormDocument::String,
                    minimum_items,
                    maximum_items,
                    unique: true,
                },
            }),
        });
        document
    }

    /// The bounds this crate enforces are the contract's, not a second opinion
    /// about them.
    #[test]
    fn the_enforced_time_bounds_are_the_contract_bounds() {
        let contract: serde_norway::Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/contracts/verification-policy.schema.yaml"
        ))
        .expect("the verification policy contract is YAML");
        let bound = |field: &str, bound: &str| -> u64 {
            serde_norway::from_value(contract["properties"][field][bound].clone())
                .unwrap_or_else(|error| panic!("the contract states {field} {bound}: {error}"))
        };
        assert_eq!(
            bound("maximumAssertionLifetimeSeconds", "minimum"),
            MINIMUM_ASSERTION_LIFETIME_SECONDS
        );
        assert_eq!(
            bound("maximumAssertionLifetimeSeconds", "maximum"),
            MAXIMUM_ASSERTION_LIFETIME_SECONDS
        );
        assert_eq!(bound("clockSkewSeconds", "minimum"), 0);
        assert_eq!(
            bound("clockSkewSeconds", "maximum"),
            MAXIMUM_CLOCK_SKEW_SECONDS
        );

        let list = &contract["$defs"]["expected-form"]["oneOf"][7]["properties"];
        let list_bound = |field: &str, bound: &str| -> usize {
            serde_norway::from_value(list[field][bound].clone())
                .unwrap_or_else(|error| panic!("the contract states {field} {bound}: {error}"))
        };
        for field in ["minimumItems", "maximumItems"] {
            assert_eq!(list_bound(field, "minimum"), MINIMUM_EXPECTED_LIST_ITEMS);
            assert_eq!(list_bound(field, "maximum"), MAXIMUM_EXPECTED_LIST_ITEMS);
        }
    }

    /// A policy document is an input, and one that states a time bound the
    /// contract forbids is unusable rather than merely unsatisfied. Reading it
    /// has to refuse it: the failure-class vocabulary is frozen, so verification
    /// has no class to report it under, and honouring it would make this
    /// verifier accept assertions a conformant relying party must refuse.
    #[test]
    fn a_policy_document_stating_a_forbidden_time_bound_is_refused_when_read() {
        let refused = |document: EvidenceVerificationPolicyDocument| {
            let bytes = serde_json::to_vec(&document).expect("the document serializes");
            serde_json::from_slice::<EvidenceVerificationPolicyDocument>(&bytes)
                .expect_err("a document outside the contract bounds is refused")
                .to_string()
        };
        for (label, document) in [
            (
                "a zero lifetime",
                policy_document_with_time_bounds(MINIMUM_ASSERTION_LIFETIME_SECONDS - 1, 0),
            ),
            (
                "a lifetime past the ceiling",
                policy_document_with_time_bounds(MAXIMUM_ASSERTION_LIFETIME_SECONDS + 1, 0),
            ),
        ] {
            let message = refused(document);
            assert!(
                message.contains("maximumAssertionLifetimeSeconds"),
                "{label} is refused for the field it states: {message}"
            );
        }
        let message = refused(policy_document_with_time_bounds(
            MAXIMUM_ASSERTION_LIFETIME_SECONDS,
            MAXIMUM_CLOCK_SKEW_SECONDS + 1,
        ));
        assert!(message.contains("clockSkewSeconds"), "{message}");
    }

    #[test]
    fn verification_policy_document_requires_its_envelope() {
        let document = policy_document_with_time_bounds(3_600, 0);
        let bytes = serde_json::to_string(&document).expect("policy serializes");
        assert!(bytes.starts_with("{\"apiVersion\":\"id.registrystack.org/formats/evidence/verification-policy/v1\",\"kind\":\"EvidenceVerificationPolicy\","));
        let value = serde_json::to_value(document).expect("policy serializes");
        for member in ["apiVersion", "kind"] {
            let mut missing = value.clone();
            missing
                .as_object_mut()
                .expect("policy object")
                .remove(member);
            assert!(serde_json::from_value::<EvidenceVerificationPolicyDocument>(missing).is_err());
        }
        let mut wrong_kind = value.clone();
        wrong_kind["kind"] = serde_json::json!("EvidenceHolderBoundVerificationPolicy");
        assert!(serde_json::from_value::<EvidenceVerificationPolicyDocument>(wrong_kind).is_err());
        let mut wrong_version = value;
        wrong_version["apiVersion"] = serde_json::json!(
            "id.registrystack.org/formats/evidence/holder-bound-verification-policy/v1"
        );
        assert!(
            serde_json::from_value::<EvidenceVerificationPolicyDocument>(wrong_version).is_err()
        );
    }

    #[test]
    fn holder_bound_policy_document_requires_its_envelope() {
        let document = holder_bound_policy_document();
        let bytes = serde_json::to_string(&document).expect("policy serializes");
        assert!(bytes.starts_with("{\"apiVersion\":\"id.registrystack.org/formats/evidence/holder-bound-verification-policy/v1\",\"kind\":\"EvidenceHolderBoundVerificationPolicy\","));
        let value = serde_json::to_value(document).expect("policy serializes");
        for member in ["apiVersion", "kind"] {
            let mut missing = value.clone();
            missing
                .as_object_mut()
                .expect("policy object")
                .remove(member);
            assert!(
                serde_json::from_value::<HolderBoundPresentationPolicyDocument>(missing).is_err()
            );
        }
        let mut wrong_kind = value.clone();
        wrong_kind["kind"] = serde_json::json!("EvidenceVerificationPolicy");
        assert!(
            serde_json::from_value::<HolderBoundPresentationPolicyDocument>(wrong_kind).is_err()
        );
        let mut wrong_version = value;
        wrong_version["apiVersion"] =
            serde_json::json!("id.registrystack.org/formats/evidence/verification-policy/v1");
        assert!(
            serde_json::from_value::<HolderBoundPresentationPolicyDocument>(wrong_version).is_err()
        );
    }

    #[test]
    fn a_policy_document_at_the_contract_bounds_is_read() {
        for (lifetime, skew) in [
            (MINIMUM_ASSERTION_LIFETIME_SECONDS, 0),
            (
                MAXIMUM_ASSERTION_LIFETIME_SECONDS,
                MAXIMUM_CLOCK_SKEW_SECONDS,
            ),
        ] {
            let bytes = serde_json::to_vec(&policy_document_with_time_bounds(lifetime, skew))
                .expect("the document serializes");
            let read: EvidenceVerificationPolicyDocument = serde_json::from_slice(&bytes)
                .unwrap_or_else(|error| panic!("{lifetime}s and {skew}s skew are read: {error}"));
            assert_eq!(read.maximum_assertion_lifetime_seconds, lifetime);
            assert_eq!(read.clock_skew_seconds, skew);
        }

        for (minimum_items, maximum_items) in [
            (MINIMUM_EXPECTED_LIST_ITEMS, MINIMUM_EXPECTED_LIST_ITEMS),
            (MAXIMUM_EXPECTED_LIST_ITEMS, MAXIMUM_EXPECTED_LIST_ITEMS),
        ] {
            let bytes = serde_json::to_vec(&policy_document_with_list_bounds(
                minimum_items,
                maximum_items,
            ))
            .expect("the document serializes");
            serde_json::from_slice::<EvidenceVerificationPolicyDocument>(&bytes).unwrap_or_else(
                |error| panic!("{minimum_items}..={maximum_items} items are read: {error}"),
            );
        }
    }

    #[test]
    fn a_legacy_list_policy_keeps_its_original_item_and_uniqueness_semantics() {
        let mut value = serde_json::to_value(policy_document_with_list_bounds(1, 4))
            .expect("policy document serializes");
        let list = value["expectedOutputs"][0]["form"]
            .as_object_mut()
            .expect("list policy object");
        list.remove("items");
        list.remove("unique");

        let document: EvidenceVerificationPolicyDocument =
            serde_json::from_value(value.clone()).expect("legacy list policy remains readable");
        let round_trip = serde_json::to_value(&document).expect("legacy policy serializes");
        assert_eq!(round_trip, value);
        let policy = document
            .try_into_policy("2026-08-02T12:00:00Z".parse().expect("time"))
            .expect("legacy list policy remains usable");
        let form = &policy.expected_outputs[0].form;
        assert!(matches!(
            form,
            ExpectedValueForm::List {
                item_form: ExpectedListItemForm::LegacyAny,
                unique: false,
                ..
            }
        ));
        assert!(expected_form_is_valid(form));

        let mixed: crate::model::PublicValue = serde_json::from_value(serde_json::json!([
            "same",
            "same",
            {
                "form": "audience-scoped-entity-reference",
                "reference": "urn:example:reference"
            }
        ]))
        .expect("legacy-compatible list");
        assert!(value_matches_form(&mixed, form));

        value["expectedOutputs"][0]["form"]["unique"] = serde_json::json!(true);
        assert!(serde_json::from_value::<EvidenceVerificationPolicyDocument>(value).is_err());
    }

    #[test]
    fn a_policy_document_stating_a_forbidden_list_bound_is_refused_when_read() {
        for (label, minimum_items, maximum_items) in [
            ("zero minimum", 0, 1),
            (
                "minimum past the ceiling",
                MAXIMUM_EXPECTED_LIST_ITEMS + 1,
                MAXIMUM_EXPECTED_LIST_ITEMS,
            ),
            ("zero maximum", 1, 0),
            (
                "maximum past the ceiling",
                MINIMUM_EXPECTED_LIST_ITEMS,
                MAXIMUM_EXPECTED_LIST_ITEMS + 1,
            ),
        ] {
            let bytes = serde_json::to_vec(&policy_document_with_list_bounds(
                minimum_items,
                maximum_items,
            ))
            .expect("the document serializes");
            assert!(
                serde_json::from_slice::<EvidenceVerificationPolicyDocument>(&bytes).is_err(),
                "{label} was accepted"
            );
        }
    }

    /// The document fields are public, so a caller can build one in code
    /// without going through a reader. The conversion to a policy is the second
    /// place the bounds hold.
    #[test]
    fn a_policy_bounds_refusal_never_repeats_the_stated_value() {
        let refusals = [
            PolicyBoundsError::AssertionLifetime(7_654_321),
            PolicyBoundsError::ClockSkew(7_654_321),
            PolicyBoundsError::MinimumItems(7_654_321),
            PolicyBoundsError::MaximumItems(7_654_321),
            PolicyBoundsError::KeyBindingAge(7_654_321),
        ];
        for refusal in refusals {
            assert!(
                !refusal.to_string().contains("7654321"),
                "the refusal repeats the stated value: {refusal}"
            );
        }
    }

    #[test]
    fn a_policy_document_built_in_code_cannot_widen_the_contract_bounds() {
        let now = "2026-08-02T12:00:00Z".parse().expect("time parses");
        let refusal = |lifetime, skew| {
            policy_document_with_time_bounds(lifetime, skew)
                .try_into_policy(now)
                .map(|_| ())
        };
        assert_eq!(
            refusal(MAXIMUM_ASSERTION_LIFETIME_SECONDS + 1, 0),
            Err(PolicyBoundsError::AssertionLifetime(
                MAXIMUM_ASSERTION_LIFETIME_SECONDS + 1
            ))
        );
        assert_eq!(refusal(0, 0), Err(PolicyBoundsError::AssertionLifetime(0)));
        assert_eq!(
            refusal(
                MAXIMUM_ASSERTION_LIFETIME_SECONDS,
                MAXIMUM_CLOCK_SKEW_SECONDS + 1
            ),
            Err(PolicyBoundsError::ClockSkew(MAXIMUM_CLOCK_SKEW_SECONDS + 1))
        );
        let policy = policy_document_with_time_bounds(
            MAXIMUM_ASSERTION_LIFETIME_SECONDS,
            MAXIMUM_CLOCK_SKEW_SECONDS,
        )
        .try_into_policy(now)
        .expect("a document at the bounds converts");
        assert_eq!(
            policy.maximum_assertion_lifetime(),
            Duration::from_secs(MAXIMUM_ASSERTION_LIFETIME_SECONDS)
        );
        assert_eq!(
            policy.clock_skew(),
            Duration::from_secs(MAXIMUM_CLOCK_SKEW_SECONDS)
        );

        assert_eq!(
            policy_document_with_list_bounds(0, 1)
                .try_into_policy(now)
                .map(|_| ()),
            Err(PolicyBoundsError::MinimumItems(0))
        );
        assert_eq!(
            policy_document_with_list_bounds(1, MAXIMUM_EXPECTED_LIST_ITEMS + 1)
                .try_into_policy(now)
                .map(|_| ()),
            Err(PolicyBoundsError::MaximumItems(
                MAXIMUM_EXPECTED_LIST_ITEMS + 1
            ))
        );
    }

    /// Re-verifying a retained response is the third way to a policy, and it
    /// never reads a document, so it carries the same bounds itself.
    #[test]
    fn an_accepted_transaction_cannot_widen_the_contract_bounds() {
        let evidence = fixture_evidence();
        let now = "2026-08-02T12:00:00Z".parse().expect("time parses");
        let policy_for_bounds = |lifetime, skew| {
            EvidenceVerificationPolicy::from_accepted_transaction(
                &evidence,
                evidence.request_nonce.as_deref().expect("audience-scoped"),
                lifetime,
                now,
                skew,
            )
        };
        assert_eq!(
            policy_for_bounds(MAXIMUM_ASSERTION_LIFETIME_SECONDS + 1, 0).map(|_| ()),
            Err(PolicyBoundsError::AssertionLifetime(
                MAXIMUM_ASSERTION_LIFETIME_SECONDS + 1
            ))
        );
        assert_eq!(
            policy_for_bounds(0, 0).map(|_| ()),
            Err(PolicyBoundsError::AssertionLifetime(0))
        );
        assert_eq!(
            policy_for_bounds(48 * 60 * 60, MAXIMUM_CLOCK_SKEW_SECONDS + 1).map(|_| ()),
            Err(PolicyBoundsError::ClockSkew(MAXIMUM_CLOCK_SKEW_SECONDS + 1))
        );
        let policy = policy_for_bounds(MINIMUM_ASSERTION_LIFETIME_SECONDS, 0)
            .expect("a transaction at the bounds builds a policy");
        assert_eq!(
            policy.maximum_assertion_lifetime(),
            Duration::from_secs(MINIMUM_ASSERTION_LIFETIME_SECONDS)
        );
        assert_eq!(policy.clock_skew(), Duration::ZERO);
    }

    #[tokio::test]
    async fn expected_output_contract_is_exact_after_signature_verification() {
        let (jws, jwks, policy) = signed_fixture().await;

        let mut missing = policy.clone();
        missing.expected_outputs.clear();
        let mut extra = policy.clone();
        extra.expected_outputs.push(ExpectedOutput {
            handle: "other-concept".to_string(),
            concept: "urn:example:other-concept".to_string(),
            required: true,
            form: ExpectedValueForm::Boolean,
        });
        let mut duplicated = policy.clone();
        duplicated.expected_outputs.push(ExpectedOutput {
            handle: "duplicated-concept".to_string(),
            concept: policy.expected_outputs[0].concept.clone(),
            required: true,
            form: ExpectedValueForm::Boolean,
        });
        let mut wrong_concept = policy.clone();
        wrong_concept.expected_outputs[0].concept = "urn:example:unexpected".to_string();
        let mut wrong_form = policy.clone();
        wrong_form.expected_outputs[0].form = ExpectedValueForm::String;
        let mut wrong_cardinality = policy.clone();
        wrong_cardinality.expected_outputs[0].form = ExpectedValueForm::List {
            item_form: ExpectedListItemForm::String,
            minimum_items: 2,
            maximum_items: 4,
            unique: true,
        };
        for broken in [
            missing,
            extra,
            duplicated,
            wrong_concept,
            wrong_form,
            wrong_cardinality,
        ] {
            assert_eq!(
                verify_flattened_jws(&jws, &jwks, &broken),
                Err(VerificationError::Policy)
            );
        }
    }

    #[tokio::test]
    async fn optional_output_may_be_absent_but_a_required_output_must_appear() {
        let (jws, jwks, policy) = signed_fixture().await;
        let optional = ExpectedOutput {
            handle: "optional-status".to_string(),
            concept: "urn:example:optional-status".to_string(),
            required: false,
            form: ExpectedValueForm::String,
        };

        let mut with_optional = policy.clone();
        with_optional.expected_outputs.push(optional.clone());
        verify_flattened_jws(&jws, &jwks, &with_optional)
            .expect("an absent optional output preserves policy conformance");

        let mut with_missing_required = policy;
        with_missing_required.expected_outputs.push(ExpectedOutput {
            required: true,
            ..optional
        });
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &with_missing_required),
            Err(VerificationError::Policy)
        );
    }

    #[tokio::test]
    async fn an_optional_output_that_is_present_remains_closed() {
        let mut evidence = fixture_evidence();
        evidence.supported_values.push(SupportedValue {
            provides_value_for: "urn:example:optional-status".to_string(),
            value: PublicValue::String("available".to_string()),
        });
        let (jws, jwks, mut policy) = signed_evidence(
            evidence,
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        )
        .await;
        policy.expected_outputs[1].handle = "optional-status".to_string();
        policy.expected_outputs[1].required = false;
        verify_flattened_jws(&jws, &jwks, &policy)
            .expect("a present optional output with its declared form verifies");

        policy.expected_outputs[1].form = ExpectedValueForm::Boolean;
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::Policy)
        );
    }

    #[tokio::test]
    async fn unknown_and_duplicate_actual_outputs_fail_closed() {
        let mut unknown_evidence = fixture_evidence();
        unknown_evidence.supported_values.push(SupportedValue {
            provides_value_for: "urn:example:undeclared".to_string(),
            value: PublicValue::String("not-in-policy".to_string()),
        });
        let (unknown_jws, unknown_jwks, mut unknown_policy) = signed_evidence(
            unknown_evidence,
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        )
        .await;
        unknown_policy.expected_outputs.pop();
        assert_eq!(
            verify_flattened_jws(&unknown_jws, &unknown_jwks, &unknown_policy),
            Err(VerificationError::Policy)
        );

        let mut duplicate_evidence = fixture_evidence();
        duplicate_evidence
            .supported_values
            .push(duplicate_evidence.supported_values[0].clone());
        let (duplicate_jws, duplicate_jwks, mut duplicate_policy) = signed_evidence(
            duplicate_evidence,
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        )
        .await;
        duplicate_policy.expected_outputs.truncate(1);
        assert_eq!(
            verify_flattened_jws(&duplicate_jws, &duplicate_jwks, &duplicate_policy),
            Err(VerificationError::Policy)
        );
    }

    #[tokio::test]
    async fn list_outputs_close_item_form_bounds_and_uniqueness() {
        use crate::model::ScalarOrEntityReference;

        let list_evidence = |items: &[&str]| {
            let mut evidence = fixture_evidence();
            evidence.supported_values[0].value = PublicValue::List(
                items
                    .iter()
                    .map(|item| ScalarOrEntityReference::String((*item).to_string()))
                    .collect(),
            );
            evidence
        };

        let (jws, jwks, mut policy) = signed_evidence(
            list_evidence(&["alpha", "beta"]),
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        )
        .await;
        policy.expected_outputs[0].form = ExpectedValueForm::List {
            item_form: ExpectedListItemForm::String,
            minimum_items: 1,
            maximum_items: 3,
            unique: true,
        };
        verify_flattened_jws(&jws, &jwks, &policy)
            .expect("a unique string list inside the declared bounds verifies");

        let mut below_minimum = policy.clone();
        below_minimum.expected_outputs[0].form = ExpectedValueForm::List {
            item_form: ExpectedListItemForm::String,
            minimum_items: 3,
            maximum_items: 4,
            unique: true,
        };
        let mut above_maximum = policy.clone();
        above_maximum.expected_outputs[0].form = ExpectedValueForm::List {
            item_form: ExpectedListItemForm::String,
            minimum_items: 1,
            maximum_items: 1,
            unique: true,
        };
        let mut wrong_item_form = policy.clone();
        wrong_item_form.expected_outputs[0].form = ExpectedValueForm::List {
            item_form: ExpectedListItemForm::EntityReference,
            minimum_items: 1,
            maximum_items: 3,
            unique: true,
        };
        let mut uniqueness_disabled = policy.clone();
        uniqueness_disabled.expected_outputs[0].form = ExpectedValueForm::List {
            item_form: ExpectedListItemForm::String,
            minimum_items: 1,
            maximum_items: 3,
            unique: false,
        };
        for broken in [
            below_minimum,
            above_maximum,
            wrong_item_form,
            uniqueness_disabled,
        ] {
            assert_eq!(
                verify_flattened_jws(&jws, &jwks, &broken),
                Err(VerificationError::Policy)
            );
        }

        let (duplicate_jws, duplicate_jwks, duplicate_policy) = signed_evidence(
            list_evidence(&["alpha", "alpha"]),
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        )
        .await;
        assert_eq!(
            verify_flattened_jws(&duplicate_jws, &duplicate_jwks, &duplicate_policy),
            Err(VerificationError::Policy)
        );
    }

    #[tokio::test]
    async fn output_handles_are_closed_and_unique() {
        let (jws, jwks, policy) = signed_fixture().await;

        let mut invalid = policy.clone();
        invalid.expected_outputs[0].handle = "Uppercase".to_string();
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &invalid),
            Err(VerificationError::Policy)
        );

        let mut duplicate = policy;
        duplicate.expected_outputs.push(ExpectedOutput {
            handle: duplicate.expected_outputs[0].handle.clone(),
            concept: "urn:example:optional-status".to_string(),
            required: false,
            form: ExpectedValueForm::String,
        });
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &duplicate),
            Err(VerificationError::Policy)
        );
    }

    #[test]
    fn output_policy_document_serializes_the_complete_closed_shape() {
        let output = ExpectedOutputDocument {
            handle: "status-codes".to_string(),
            concept: "urn:example:status-codes".to_string(),
            required: false,
            form: ExpectedFormDocument::List(ExpectedListFormDocument {
                list: ExpectedListDocument {
                    items: ExpectedListItemFormDocument::String,
                    minimum_items: 1,
                    maximum_items: 3,
                    unique: true,
                },
            }),
        };
        assert_eq!(
            serde_json::to_value(&output).expect("output serializes"),
            json!({
                "handle": "status-codes",
                "concept": "urn:example:status-codes",
                "required": false,
                "form": {
                    "type": "list",
                    "items": "string",
                    "minimumItems": 1,
                    "maximumItems": 3,
                    "unique": true
                }
            })
        );

        let mut widened = serde_json::to_value(output).expect("output serializes");
        widened
            .as_object_mut()
            .expect("output is an object")
            .insert("selector".to_string(), json!("must-not-be-published"));
        serde_json::from_value::<ExpectedOutputDocument>(widened)
            .expect_err("the output policy document accepted an unknown field");
    }

    /// Every expected form is a mapping whose `type` member names it, and it
    /// is written back the way it was read.
    #[test]
    fn an_expected_form_is_a_mapping_tagged_by_type() {
        for form in [
            json!({"type": "boolean"}),
            json!({"type": "integer"}),
            json!({"type": "string"}),
            json!({"type": "date-bucket"}),
            json!({"type": "time-bucket"}),
            json!({"type": "entity-reference"}),
            json!({"type": "structured"}),
            json!({
                "type": "list", "items": "string",
                "minimumItems": 1, "maximumItems": 8, "unique": true
            }),
            json!({
                "type": "list", "items": "entity-reference",
                "minimumItems": 2, "maximumItems": 2, "unique": true
            }),
        ] {
            let document: ExpectedFormDocument = serde_json::from_value(form.clone())
                .unwrap_or_else(|error| panic!("{form} is read: {error}"));
            assert_eq!(
                serde_json::to_value(&document).expect("the form serializes"),
                form
            );
        }
        assert!(matches!(
            serde_json::from_value(json!({"type": "date-bucket"})),
            Ok(ExpectedFormDocument::Scalar(
                ExpectedScalarFormDocument::DateBucket
            ))
        ));
        assert!(matches!(
            serde_json::from_value(json!({
                "type": "list", "items": "string",
                "minimumItems": 1, "maximumItems": 8, "unique": true
            })),
            Ok(ExpectedFormDocument::List(ExpectedListFormDocument {
                list: ExpectedListDocument {
                    items: ExpectedListItemFormDocument::String,
                    minimum_items: 1,
                    maximum_items: 8,
                    unique: true,
                }
            }))
        ));
    }

    /// The shapes a form was written in before it was tagged are refused:
    /// a plain string, and the list's members under a `list` key.
    #[test]
    fn an_untagged_expected_form_is_refused() {
        for form in [
            json!("boolean"),
            json!("entity-reference"),
            json!({"list": {
                "items": "string", "minimumItems": 1, "maximumItems": 8, "unique": true
            }}),
            json!({"boolean": {}}),
        ] {
            serde_json::from_value::<ExpectedFormDocument>(form.clone())
                .expect_err(&format!("{form} is not a tagged form"));
        }
    }

    #[test]
    fn an_expected_form_refuses_what_its_variant_does_not_declare() {
        for (label, form) in [
            (
                "a member beside a form that has none",
                json!({"type": "boolean", "items": "string"}),
            ),
            (
                "an unknown member in a list form",
                json!({
                    "type": "list", "items": "string", "minimumItems": 1,
                    "maximumItems": 8, "unique": true, "selector": "undeclared"
                }),
            ),
            ("a form without its type", json!({})),
            (
                "a list form without its type",
                json!({"items": "string", "minimumItems": 1, "maximumItems": 8, "unique": true}),
            ),
        ] {
            serde_json::from_value::<ExpectedFormDocument>(form).expect_err(label);
        }

        let message = serde_json::from_value::<ExpectedFormDocument>(json!({"type": "decimal"}))
            .expect_err("an unknown form is refused")
            .to_string();
        for variant in [
            "boolean",
            "integer",
            "string",
            "date-bucket",
            "time-bucket",
            "entity-reference",
            "structured",
            "list",
        ] {
            assert!(
                message.contains(&format!("`{variant}`")),
                "the refusal names {variant}: {message}"
            );
        }
    }

    #[tokio::test]
    async fn authenticity_is_reported_separately_from_current_validity() {
        // Verified after expiry: still authentic and policy-conformant, but
        // not current evidence.
        let (jws, jwks, mut policy) = signed_fixture().await;
        policy.now = "2026-08-04T00:00:00Z".parse().expect("time parses");
        let report = verify_flattened_jws_report(&jws, &jwks, &policy)
            .expect("expired assertion remains cryptographically authentic");
        assert!(!report.currently_valid);
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::Time)
        );

        // While current, both entry points agree.
        let (jws, jwks, policy) = signed_fixture().await;
        let report = verify_flattened_jws_report(&jws, &jwks, &policy).expect("report verifies");
        assert!(report.currently_valid);

        // A mutated payload is not authentic in either entry point.
        let mut value: serde_json::Value = serde_json::from_slice(&jws).expect("JWS parses");
        let payload = value["payload"].as_str().expect("payload").to_string();
        value["payload"] = Value::String(format!("A{}", &payload[1..]));
        let mutated = serde_json::to_vec(&value).expect("serializes");
        assert!(verify_flattened_jws_report(&mutated, &jwks, &policy).is_err());
    }

    #[tokio::test]
    async fn assertion_lifetime_above_the_accepted_maximum_fails() {
        let (jws, jwks, mut policy) = signed_fixture().await;
        policy.maximum_assertion_lifetime = Duration::from_secs(60 * 60);
        assert_eq!(
            verify_flattened_jws(&jws, &jwks, &policy),
            Err(VerificationError::Time)
        );
        assert!(verify_flattened_jws_report(&jws, &jwks, &policy).is_err());
    }

    #[tokio::test]
    async fn unsigned_envelope_is_rejected_by_the_strict_jws_verifier() {
        let (_, jwks, policy) = signed_fixture().await;
        let envelope = crate::model::UnsignedEvidenceEnvelope {
            schema: crate::EVIDENCE_UNSIGNED_ENVELOPE_SCHEMA_V1.to_owned(),
            envelope_type: crate::model::UnsignedEnvelopeType::UnsignedEvidenceEnvelope,
            integrity_protection: crate::model::UnsignedIntegrityProtection::None,
            warning: crate::model::UnsignedEnvelopeWarning::NotCryptographicallyVerifiable,
            evidence: fixture_evidence(),
        };
        let serialized = serde_json::to_vec(&envelope).expect("envelope serializes");
        assert_eq!(
            verify_flattened_jws(&serialized, &jwks, &policy),
            Err(VerificationError::MalformedJws)
        );
        assert!(verify_flattened_jws_report(&serialized, &jwks, &policy).is_err());
    }

    #[tokio::test]
    async fn retired_public_key_verifies_only_while_published_and_payload_is_current() {
        let evidence = fixture_evidence();
        let header = json!({
            "alg": "ES256",
            "kid": RETIRED_KEY_ID,
            "typ": EVIDENCE_JWS_TYP,
            "cty": EVIDENCE_JWS_CTY
        });
        let (serialized, retired_public) =
            sign_with_protected_header(RETIRED_PRIVATE_JWK, header, &evidence).await;

        let active_private = PrivateJwk::parse(PRIVATE_JWK).expect("active key parses");
        let active_public = LocalJwkSigner::new(active_private)
            .expect("active signer builds")
            .public_jwk();
        let with_retired =
            jwks_document(active_public.clone(), [retired_public]).expect("rotated JWKS builds");
        let without_retired = jwks_document(active_public, []).expect("active JWKS builds");
        let (_, _, policy) = signed_fixture().await;

        assert!(verify_flattened_jws(&serialized, &with_retired, &policy).is_ok());
        assert_eq!(
            verify_flattened_jws(&serialized, &without_retired, &policy),
            Err(VerificationError::Key)
        );

        let mut outside_window = policy;
        outside_window.now = "2026-08-03T00:00:31Z".parse().expect("time parses");
        assert_eq!(
            verify_flattened_jws(&serialized, &with_retired, &outside_window),
            Err(VerificationError::Time)
        );
    }

    #[tokio::test]
    async fn active_plus_maximum_retired_keys_is_a_usable_trusted_set() {
        let (jws, _, policy) = signed_fixture().await;
        let private = PrivateJwk::parse(PRIVATE_JWK).expect("active key parses");
        let active = LocalJwkSigner::new(private)
            .expect("active signer builds")
            .public_jwk();
        let retired = (0..32).map(|_| generated_public_jwk());
        let maximum = jwks_document(active.clone(), retired).expect("maximum JWKS builds");
        assert_eq!(maximum.keys.len(), MAX_TRUSTED_KEYS);
        assert!(verify_flattened_jws(&jws, &maximum, &policy).is_ok());

        let mut excess = maximum;
        let extra = generated_public_jwk();
        excess
            .keys
            .push(serde_json::to_value(extra).expect("extra key serializes"));
        assert_eq!(
            verify_flattened_jws(&jws, &excess, &policy),
            Err(VerificationError::Key)
        );
    }

    /// A relying party pins its trusted key set once, long before any response
    /// arrives. This check is what lets it learn there that the set is unusable,
    /// so it must refuse exactly what verification refuses.
    #[tokio::test]
    async fn the_pinned_key_set_check_agrees_with_what_verification_would_refuse() {
        let (jws, usable, policy) = signed_fixture().await;
        assert!(trusted_keys_are_usable(&usable).is_ok());
        assert!(verify_flattened_jws(&jws, &usable, &policy).is_ok());

        let one_key = usable.keys[0].clone();
        let mut private_material = one_key.clone();
        private_material["d"] = serde_json::json!("cHJpdmF0ZS1zY2FsYXItcGxhY2Vob2xkZXI");
        let mut absent_kid = one_key.clone();
        absent_kid
            .as_object_mut()
            .expect("the key is an object")
            .remove("kid");
        let mut empty_kid = one_key.clone();
        empty_kid["kid"] = serde_json::json!("");
        let mut malformed_point = one_key.clone();
        malformed_point["x"] = serde_json::json!(URL_SAFE_NO_PAD.encode([0_u8; 32]));
        malformed_point["y"] = serde_json::json!(URL_SAFE_NO_PAD.encode([0_u8; 32]));
        let malformed_key: PublicJwk = serde_json::from_value(malformed_point.clone())
            .expect("the structurally complete malformed key deserializes");
        malformed_point["kid"] = serde_json::json!(malformed_key
            .jkt()
            .expect("the malformed coordinates still have a thumbprint"));
        for keys in [
            // Nothing to verify against.
            vec![],
            // Private material a public set must never carry.
            vec![private_material],
            // No identifier to select the key by.
            vec![absent_kid],
            vec![empty_kid],
            // Structurally complete ES256 coordinates that are not a curve point.
            vec![malformed_point],
            // Two keys claiming one identifier.
            vec![one_key.clone(), one_key.clone()],
            // Not the signature algorithm the profile fixes.
            vec![
                serde_json::json!({"kty": "EC", "crv": "P-256", "kid": "es256", "alg": "ES256",
                "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}),
            ],
        ] {
            let refused = JwksDocument { keys };
            assert_eq!(
                trusted_keys_are_usable(&refused),
                Err(VerificationError::Key),
                "the pinning check accepted a set verification refuses"
            );
            assert_eq!(
                verify_flattened_jws(&jws, &refused, &policy),
                Err(VerificationError::Key),
                "verification and the pinning check disagree"
            );
        }
    }

    /// Issue the fixture as an SD-JWT VC through the same signer, mapping, and
    /// key set the runtime uses.
    async fn issued_sd_jwt_vc() -> (String, JwksDocument, EvidenceVerificationPolicy) {
        let evidence = fixture_evidence();
        let signer = fixture_signer().await;
        let input = crate::sdjwt_vc::issuance_input(&evidence, None, &BTreeMap::new())
            .expect("evidence maps");
        let serialized = signer
            .sign_sd_jwt_vc(input)
            .await
            .expect("SD-JWT VC serializes");
        let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        let policy = policy_for(
            &evidence,
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        );
        (serialized, jwks, policy)
    }

    pub(super) async fn fixture_signer() -> EvidenceSigner {
        let private = PrivateJwk::parse(PRIVATE_JWK).expect("key parses");
        let provider: Arc<dyn SigningProvider> =
            Arc::new(LocalJwkSigner::new(private).expect("signer builds"));
        EvidenceSigner::initialize(provider, KEY_ID)
            .await
            .expect("signer initializes")
    }

    /// Split an issued serialization into its JWT and its disclosures.
    pub(super) fn split_issued_sd_jwt(serialized: &str) -> (String, Vec<String>) {
        let body = serialized.strip_suffix('~').expect("trailing tilde");
        let mut segments = body.split('~');
        let jwt = segments.next().expect("JWT segment").to_owned();
        (jwt, segments.map(str::to_owned).collect())
    }

    pub(super) fn join_sd_jwt(jwt: &str, disclosures: &[String]) -> String {
        let mut serialized = jwt.to_owned();
        for disclosure in disclosures {
            serialized.push('~');
            serialized.push_str(disclosure);
        }
        serialized.push('~');
        serialized
    }

    pub(super) fn encode_disclosure(salt: &str, name: &str, value: Value) -> String {
        URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!([salt, name, value])).expect("disclosure serializes"))
    }

    /// The digest a disclosure's bytes hash to under the issuance profile.
    pub(super) fn disclosure_digest(disclosure: &str) -> String {
        URL_SAFE_NO_PAD.encode(presentation_disclosure_hash(disclosure))
    }

    /// Re-sign the fixture credential over caller-mutated claims, keeping the
    /// presented disclosures, so a test can present a signed payload no issuer
    /// would produce while the signature stays authentic.
    async fn reissued_with_claims(disclosures: &[String], claims: &Map<String, Value>) -> String {
        let header = json!({"alg": "ES256", "kid": KEY_ID, "typ": EVIDENCE_SD_JWT_VC_TYP});
        let payload = serde_json::to_vec(claims).expect("claims serialize");
        let reissued = sign_compact_jwt(&header, &payload, PRIVATE_JWK).await;
        join_sd_jwt(&reissued, disclosures)
    }

    /// Re-issue the fixture credential with `disclosures[0]` replaced by a
    /// caller-built disclosure, re-signing the payload so the signed digest set
    /// commits to the replacement. A refusal of the result therefore comes
    /// from the disclosure's own content, not from an unresolved digest.
    async fn reissued_with_replacement_disclosure(
        jwt: &str,
        disclosures: &[String],
        replacement: &str,
    ) -> String {
        let mut claims = sd_jwt_claims(jwt);
        let root = claims
            .get_mut("_sd")
            .and_then(Value::as_array_mut)
            .expect("root digest array");
        let slot = root
            .iter()
            .position(|digest| digest.as_str() == Some(&disclosure_digest(&disclosures[0])))
            .expect("the replaced disclosure's digest is signed");
        root[slot] = Value::String(disclosure_digest(replacement));
        let mut presented = disclosures.to_vec();
        presented[0] = replacement.to_owned();
        reissued_with_claims(&presented, &claims).await
    }

    /// Decode the signed JWT payload of an issued serialization.
    pub(super) fn sd_jwt_claims(jwt: &str) -> Map<String, Value> {
        let encoded = jwt.split('.').nth(1).expect("payload segment");
        let decoded = URL_SAFE_NO_PAD.decode(encoded).expect("payload decodes");
        serde_json::from_slice(&decoded).expect("payload parses")
    }

    /// Re-encode a JWT with a replaced segment, keeping the original signature.
    fn replace_segment(jwt: &str, index: usize, replacement: &str) -> String {
        let mut parts: Vec<String> = jwt.split('.').map(str::to_owned).collect();
        parts[index] = replacement.to_owned();
        parts.join(".")
    }

    #[tokio::test]
    async fn sd_jwt_vc_round_trips_and_verifies_under_the_same_policy() {
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let evidence =
            verify_sd_jwt_vc(serialized.as_bytes(), &jwks, &policy).expect("SD-JWT VC verifies");
        // The rebuilt payload is the payload the signed JWS would carry.
        assert_eq!(evidence, fixture_evidence());
    }

    /// Standard base64 of arbitrary bytes standing in for a DER certificate;
    /// the verifier compares certificate bytes and never parses them.
    fn certificate_stand_in(label: &str) -> String {
        use base64::engine::general_purpose::STANDARD;
        STANDARD.encode(format!("certificate-{label}"))
    }

    /// The issued credential with an `x5c` header member added and the
    /// signature recomputed, so a refusal comes from the header rule alone.
    async fn with_x5c_header(serialized: &str, x5c: Value) -> String {
        let (jwt, disclosures) = split_issued_sd_jwt(serialized);
        let claims = sd_jwt_claims(&jwt);
        let header = json!({
            "alg": "ES256", "kid": KEY_ID, "typ": EVIDENCE_SD_JWT_VC_TYP, "x5c": x5c
        });
        let payload = serde_json::to_vec(&claims).expect("claims serialize");
        let reissued = sign_compact_jwt(&header, &payload, PRIVATE_JWK).await;
        join_sd_jwt(&reissued, &disclosures)
    }

    fn pin_x5c(jwks: &mut JwksDocument, x5c: Value) {
        jwks.keys[0]
            .as_object_mut()
            .expect("key is an object")
            .insert("x5c".to_owned(), x5c);
    }

    #[tokio::test]
    async fn x5c_header_is_accepted_only_when_the_pinned_key_carries_the_same_leaf() {
        let (serialized, mut jwks, policy) = issued_sd_jwt_vc().await;
        let leaf = certificate_stand_in("leaf");
        let chain = json!([leaf, certificate_stand_in("intermediate")]);
        let carried = with_x5c_header(&serialized, chain.clone()).await;

        // No x5c on the pinned key: refused as an unknown header member.
        assert_eq!(
            verify_sd_jwt_vc(carried.as_bytes(), &jwks, &policy),
            Err(VerificationError::ProtectedHeader)
        );

        // The pinned key carries the same chain.
        pin_x5c(&mut jwks, chain);
        assert_eq!(
            verify_sd_jwt_vc(carried.as_bytes(), &jwks, &policy)
                .expect("a header leaf equal to the pinned leaf verifies"),
            fixture_evidence()
        );

        // Only the leaf is compared: a different chain behind the same leaf passes.
        pin_x5c(&mut jwks, json!([leaf]));
        assert!(verify_sd_jwt_vc(carried.as_bytes(), &jwks, &policy).is_ok());

        // A different leaf is refused even though the signature is authentic.
        pin_x5c(&mut jwks, json!([certificate_stand_in("other-leaf")]));
        assert_eq!(
            verify_sd_jwt_vc(carried.as_bytes(), &jwks, &policy),
            Err(VerificationError::ProtectedHeader)
        );

        // A header leaf matching only a later pinned certificate is refused.
        pin_x5c(&mut jwks, json!([certificate_stand_in("other-leaf"), leaf]));
        assert_eq!(
            verify_sd_jwt_vc(carried.as_bytes(), &jwks, &policy),
            Err(VerificationError::ProtectedHeader)
        );
    }

    #[tokio::test]
    async fn a_pinned_x5c_member_does_not_affect_credentials_without_the_header() {
        let (serialized, mut jwks, policy) = issued_sd_jwt_vc().await;
        pin_x5c(&mut jwks, json!([certificate_stand_in("leaf")]));
        assert!(trusted_keys_are_usable(&jwks).is_ok());
        assert!(verify_sd_jwt_vc(serialized.as_bytes(), &jwks, &policy).is_ok());
    }

    #[tokio::test]
    async fn malformed_x5c_headers_and_pinned_members_are_refused() {
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let leaf = certificate_stand_in("leaf");
        for header_x5c in [
            json!([]),
            json!("not-an-array"),
            json!([7]),
            json!(["***not-base64***"]),
            json!([leaf, leaf, leaf, leaf, leaf, leaf, leaf, leaf, leaf]),
        ] {
            let mut pinned = jwks.clone();
            pin_x5c(&mut pinned, json!([leaf]));
            let credential = with_x5c_header(&serialized, header_x5c.clone()).await;
            assert_eq!(
                verify_sd_jwt_vc(credential.as_bytes(), &pinned, &policy),
                Err(VerificationError::ProtectedHeader),
                "{header_x5c}"
            );
        }
        for pinned_x5c in [
            json!([]),
            json!("not-an-array"),
            json!([7]),
            json!(["***not-base64***"]),
            json!([leaf, leaf, leaf, leaf, leaf, leaf, leaf, leaf, leaf]),
        ] {
            let mut pinned = jwks.clone();
            pin_x5c(&mut pinned, pinned_x5c.clone());
            assert_eq!(
                trusted_keys_are_usable(&pinned),
                Err(VerificationError::Key),
                "{pinned_x5c}"
            );
        }
    }

    #[tokio::test]
    async fn x5c_in_the_flattened_jws_header_stays_refused_with_a_pinned_chain() {
        let evidence = fixture_evidence();
        let leaf = certificate_stand_in("leaf");
        let header = json!({
            "alg": "ES256", "kid": KEY_ID, "typ": EVIDENCE_JWS_TYP,
            "cty": EVIDENCE_JWS_CTY, "x5c": [leaf]
        });
        let (serialized, public) = sign_with_protected_header(PRIVATE_JWK, header, &evidence).await;
        let mut jwks = jwks_document(public, []).expect("JWKS builds");
        pin_x5c(&mut jwks, json!([leaf]));
        let (_, _, policy) = signed_fixture().await;
        assert_eq!(
            verify_flattened_jws(&serialized, &jwks, &policy),
            Err(VerificationError::ProtectedHeader)
        );
    }

    #[tokio::test]
    async fn revoked_key_rejects_sd_jwt_even_when_cached_jwks_still_contains_it() {
        let (serialized, jwks, mut policy) = issued_sd_jwt_vc().await;
        policy.revoked_key_ids = vec![KEY_ID.to_owned()];

        assert_eq!(
            verify_sd_jwt_vc(serialized.as_bytes(), &jwks, &policy),
            Err(VerificationError::Key)
        );
    }

    #[tokio::test]
    async fn structured_value_round_trips_as_top_level_field_disclosures() {
        let mut evidence = fixture_evidence();
        evidence.supported_values = vec![SupportedValue {
            provides_value_for: "urn:example:concept:birth-certificate".to_owned(),
            value: PublicValue::Structured(StructuredValue {
                form: StructuredValueForm::ReviewedStructuredValue,
                schema: "urn:example:schema:birth-certificate:v1".to_owned(),
                fields: BTreeMap::from([
                    ("dateOfBirth".to_owned(), json!("2000-05-23")),
                    ("familyName".to_owned(), json!("Smith")),
                    ("givenName".to_owned(), json!("John")),
                    (
                        "placeOfBirth".to_owned(),
                        json!({"city": "Dusseldorf", "country": "DE"}),
                    ),
                ]),
            }),
        }];
        let projections = BTreeMap::from([(
            "urn:example:concept:birth-certificate".to_owned(),
            "birthCertificate".to_owned(),
        )]);
        let signer = fixture_signer().await;
        let input = crate::sdjwt_vc::issuance_input(&evidence, None, &projections)
            .expect("structured evidence maps");
        let serialized = signer
            .sign_sd_jwt_vc(input)
            .await
            .expect("SD-JWT VC serializes");
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);
        let claims = sd_jwt_claims(&jwt);
        assert_eq!(
            claims["birthCertificate"]
                .as_object()
                .expect("container object")
                .keys()
                .collect::<Vec<_>>(),
            vec!["_sd"]
        );
        assert_eq!(disclosures.len(), 4);

        let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        let policy = policy_for(
            &evidence,
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        );
        let verified = verify_sd_jwt_vc(serialized.as_bytes(), &jwks, &policy)
            .expect("field-disclosed credential verifies");
        assert_eq!(verified, evidence);
    }

    #[tokio::test]
    async fn sd_jwt_vc_confirmation_is_accepted_and_carries_no_private_material() {
        let evidence = fixture_evidence();
        let signer = fixture_signer().await;
        let holder = crate::model::HolderPublicKey {
            kty: "EC".to_owned(),
            crv: "P-256".to_owned(),
            x: "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4".to_owned(),
            y: "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU".to_owned(),
            alg: Some("ES256".to_owned()),
            kid: Some("holder-1".to_owned()),
        };
        let input = crate::sdjwt_vc::issuance_input(&evidence, Some(&holder), &BTreeMap::new())
            .expect("evidence maps");
        let serialized = signer
            .sign_sd_jwt_vc(input)
            .await
            .expect("SD-JWT VC serializes");
        let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        let policy = policy_for(
            &evidence,
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        );

        let (jwt, _) = split_issued_sd_jwt(&serialized);
        let claims = sd_jwt_claims(&jwt);
        assert_eq!(claims["cnf"]["jwk"]["x"], json!(holder.x));
        assert!(claims["cnf"]["jwk"].get("d").is_none());
        assert!(
            verify_sd_jwt_vc(serialized.as_bytes(), &jwks, &policy).is_ok(),
            "a confirmed credential still verifies"
        );
    }

    #[tokio::test]
    async fn sd_jwt_disclosure_modification_rejected() {
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);
        let original = URL_SAFE_NO_PAD
            .decode(&disclosures[0])
            .expect("disclosure decodes");
        let members: Vec<Value> = serde_json::from_slice(&original).expect("disclosure parses");
        let salt = members[0].as_str().expect("salt is a string");
        let name = members[1].as_str().expect("name is a string");

        let flipped = encode_disclosure(salt, name, json!(true));
        assert_eq!(
            verify_sd_jwt_vc(join_sd_jwt(&jwt, &[flipped]).as_bytes(), &jwks, &policy),
            Err(VerificationError::Disclosure)
        );

        let renamed = encode_disclosure(salt, "urn:example:other-concept", json!(false));
        assert_eq!(
            verify_sd_jwt_vc(join_sd_jwt(&jwt, &[renamed]).as_bytes(), &jwks, &policy),
            Err(VerificationError::Disclosure)
        );

        let unsalted = encode_disclosure("", name, json!(false));
        assert_eq!(
            verify_sd_jwt_vc(join_sd_jwt(&jwt, &[unsalted]).as_bytes(), &jwks, &policy),
            Err(VerificationError::Disclosure)
        );
    }

    /// The disclosure salt window and the encoded-disclosure byte ceiling.
    /// Issuance never leaves the window, so each case re-signs the credential
    /// against a replacement disclosure the signed digest set genuinely
    /// commits to; the refusals therefore come from the salt and length
    /// checks, not from an unresolved digest.
    #[tokio::test]
    async fn sd_jwt_refuses_disclosures_outside_the_salt_window_and_over_the_byte_ceiling() {
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);
        let original: Vec<Value> = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(&disclosures[0])
                .expect("fixture disclosure decodes"),
        )
        .expect("fixture disclosure parses");
        let name = original[1].as_str().expect("name is a string").to_owned();
        let value = original[2].clone();

        // The window's two edges still resolve and verify...
        for edge in [16usize, 64] {
            let replacement = encode_disclosure(
                &URL_SAFE_NO_PAD.encode(vec![0u8; edge]),
                &name,
                value.clone(),
            );
            let reissued =
                reissued_with_replacement_disclosure(&jwt, &disclosures, &replacement).await;
            assert!(
                verify_sd_jwt_vc(reissued.as_bytes(), &jwks, &policy).is_ok(),
                "a {edge}-byte salt is inside the window"
            );
        }

        // ...and one byte outside either edge is refused.
        for outside in [15usize, 65] {
            let replacement = encode_disclosure(
                &URL_SAFE_NO_PAD.encode(vec![0u8; outside]),
                &name,
                value.clone(),
            );
            let reissued =
                reissued_with_replacement_disclosure(&jwt, &disclosures, &replacement).await;
            assert_eq!(
                verify_sd_jwt_vc(reissued.as_bytes(), &jwks, &policy),
                Err(VerificationError::Disclosure)
            );
        }

        // An encoded disclosure past MAX_DISCLOSURE_BYTES is refused on its
        // length alone, before its digest is resolved.
        let oversized = encode_disclosure(
            &URL_SAFE_NO_PAD.encode([0u8; 16]),
            &name,
            json!("A".repeat(8300)),
        );
        let reissued = reissued_with_replacement_disclosure(&jwt, &disclosures, &oversized).await;
        assert_eq!(
            verify_sd_jwt_vc(reissued.as_bytes(), &jwks, &policy),
            Err(VerificationError::Disclosure)
        );
    }

    #[tokio::test]
    async fn sd_jwt_added_disclosure_rejected() {
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);

        let mut extra = disclosures.clone();
        extra.push(encode_disclosure(
            "0123456789abcdef0123ab",
            "urn:example:extra-concept",
            json!(true),
        ));
        assert_eq!(
            verify_sd_jwt_vc(join_sd_jwt(&jwt, &extra).as_bytes(), &jwks, &policy),
            Err(VerificationError::Disclosure)
        );

        // Presenting the same signed disclosure twice claims one digest twice.
        let mut repeated = disclosures.clone();
        repeated.push(disclosures[0].clone());
        assert_eq!(
            verify_sd_jwt_vc(join_sd_jwt(&jwt, &repeated).as_bytes(), &jwks, &policy),
            Err(VerificationError::Disclosure)
        );
    }

    /// Issue a structured-value credential: one container claim whose two
    /// fields are separately disclosable.
    async fn structured_sd_jwt_vc() -> (String, JwksDocument, EvidenceVerificationPolicy) {
        let mut evidence = fixture_evidence();
        evidence.supported_values = vec![SupportedValue {
            provides_value_for: "urn:example:concept:birth-certificate".to_owned(),
            value: PublicValue::Structured(StructuredValue {
                form: StructuredValueForm::ReviewedStructuredValue,
                schema: "urn:example:schema:birth-certificate:v1".to_owned(),
                fields: BTreeMap::from([
                    ("dateOfBirth".to_owned(), json!("2000-05-23")),
                    ("familyName".to_owned(), json!("Smith")),
                ]),
            }),
        }];
        let projections = BTreeMap::from([(
            "urn:example:concept:birth-certificate".to_owned(),
            "birthCertificate".to_owned(),
        )]);
        let signer = fixture_signer().await;
        let input = crate::sdjwt_vc::issuance_input(&evidence, None, &projections)
            .expect("structured evidence maps");
        let serialized = signer
            .sign_sd_jwt_vc(input)
            .await
            .expect("SD-JWT VC serializes");
        let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        let policy = policy_for(
            &evidence,
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        );
        (serialized, jwks, policy)
    }

    /// Duplicate digests in the signed digest set. Version 1 issues complete
    /// credentials, so one digest claiming two signed slots, whether listed
    /// twice at the root, twice inside one nested set, or once at each
    /// location, is a mutation. Each case re-signs the payload so the
    /// duplication is genuinely signed, not merely presented.
    #[tokio::test]
    async fn sd_jwt_duplicate_signed_digests_rejected() {
        // The same digest listed twice in the root set.
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);
        let mut claims = sd_jwt_claims(&jwt);
        let root = claims
            .get_mut("_sd")
            .and_then(Value::as_array_mut)
            .expect("root digest array");
        let repeated = root[0].clone();
        root.push(repeated);
        let reissued = reissued_with_claims(&disclosures, &claims).await;
        assert_eq!(
            verify_sd_jwt_vc(reissued.as_bytes(), &jwks, &policy),
            Err(VerificationError::Disclosure)
        );

        // The same digest listed twice inside one nested set.
        let (serialized, jwks, policy) = structured_sd_jwt_vc().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);
        let mut claims = sd_jwt_claims(&jwt);
        let nested = claims
            .get_mut("birthCertificate")
            .and_then(Value::as_object_mut)
            .expect("container object")
            .get_mut("_sd")
            .and_then(Value::as_array_mut)
            .expect("nested digest array");
        let repeated = nested[0].clone();
        nested.push(repeated);
        let reissued = reissued_with_claims(&disclosures, &claims).await;
        assert_eq!(
            verify_sd_jwt_vc(reissued.as_bytes(), &jwks, &policy),
            Err(VerificationError::Disclosure)
        );

        // One digest claimed at the root and inside the nested set: the two
        // locations cannot both own it.
        let mut claims = sd_jwt_claims(&jwt);
        let nested_first = claims
            .get("birthCertificate")
            .and_then(Value::as_object)
            .expect("container object")
            .get("_sd")
            .and_then(Value::as_array)
            .expect("nested digest array")[0]
            .clone();
        let root = claims
            .get_mut("_sd")
            .and_then(Value::as_array_mut)
            .expect("root digest array");
        root.push(nested_first);
        root.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
        let reissued = reissued_with_claims(&disclosures, &claims).await;
        assert_eq!(
            verify_sd_jwt_vc(reissued.as_bytes(), &jwks, &policy),
            Err(VerificationError::Disclosure)
        );
    }

    /// Re-issue a credential with `disclosures[index]` replaced by a
    /// caller-built disclosure, wherever its digest is signed, re-signing so the
    /// signed digest sets commit to the replacement.
    async fn reissued_replacing_disclosure(
        jwt: &str,
        disclosures: &[String],
        index: usize,
        replacement: &str,
    ) -> String {
        let mut claims = sd_jwt_claims(jwt);
        let old = disclosure_digest(&disclosures[index]);
        let new = disclosure_digest(replacement);
        let mut replaced = 0;
        let mut sets: Vec<&mut Vec<Value>> = Vec::new();
        for (name, member) in claims.iter_mut() {
            match member {
                Value::Array(digests) if name == "_sd" => sets.push(digests),
                Value::Object(object) => {
                    if let Some(Value::Array(digests)) = object.get_mut("_sd") {
                        sets.push(digests);
                    }
                }
                _ => {}
            }
        }
        for digests in sets {
            if let Some(slot) = digests
                .iter()
                .position(|digest| digest.as_str() == Some(&old))
            {
                digests[slot] = Value::String(new.clone());
                digests.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
                replaced += 1;
            }
        }
        assert_eq!(
            replaced, 1,
            "the replaced disclosure's digest is signed once"
        );
        let mut presented = disclosures.to_vec();
        presented[index] = replacement.to_owned();
        reissued_with_claims(&presented, &claims).await
    }

    /// The failure class of each disclosure the issuance profile does not
    /// produce, presented in place of a signed one under an authentic
    /// signature. A reserved claim name, or a value that carries a `_sd` or
    /// `...` member, is refused as a disclosure fault: the disclosure reader
    /// sees it before the payload contract could. The first disclosure of the flat credential is a root
    /// disclosure; the first of the structured credential is a field of the
    /// structured container.
    #[tokio::test]
    async fn disclosures_outside_the_issuance_profile_draw_their_failure_class() {
        let salt = URL_SAFE_NO_PAD.encode([9u8; 16]);
        let long_name = "n".repeat(129);
        let raw = |value: Value| {
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value).expect("disclosure serializes"))
        };
        let root_cases: Vec<(&str, String, Result<(), VerificationError>)> = vec![
            (
                "array element disclosure",
                raw(json!([salt, "value"])),
                Err(VerificationError::Disclosure),
            ),
            (
                "four members",
                raw(json!([salt, "name", 1, 2])),
                Err(VerificationError::Disclosure),
            ),
            (
                "salt is not a string",
                raw(json!([7, "name", 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "name is not a string",
                raw(json!([salt, 7, 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "name of an issuer-owned claim",
                raw(json!([salt, "iss", "https://other.example"])),
                Err(VerificationError::Disclosure),
            ),
            (
                "disclosure is an object",
                raw(json!({"salt": salt})),
                Err(VerificationError::Disclosure),
            ),
            (
                "salt past the salt window",
                raw(json!([URL_SAFE_NO_PAD.encode([9u8; 65]), "name", 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "salt not base64url",
                raw(json!(["!!!", "name", 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "disclosure not base64url",
                "!!!".to_owned(),
                Err(VerificationError::Disclosure),
            ),
            (
                "reserved name _sd",
                raw(json!([salt, "_sd", 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "reserved name ...",
                raw(json!([salt, "...", 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "reserved name _sd_alg",
                raw(json!([salt, "_sd_alg", 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "value carrying a digest marker",
                raw(json!([salt, "urn:example:marked", {"_sd": ["x"]}])),
                Err(VerificationError::Disclosure),
            ),
            (
                "value carrying an array element marker",
                raw(json!([salt, "urn:example:marked", [{"...": "x"}]])),
                Err(VerificationError::Disclosure),
            ),
        ];
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);
        for (name, replacement, expected) in root_cases {
            let reissued = reissued_replacing_disclosure(&jwt, &disclosures, 0, &replacement).await;
            assert_eq!(
                verify_sd_jwt_vc(reissued.as_bytes(), &jwks, &policy).map(|_| ()),
                expected,
                "root: {name}"
            );
        }

        let field_cases: Vec<(&str, String, Result<(), VerificationError>)> = vec![
            (
                "empty field name",
                raw(json!([salt, "", 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "field name past 128 bytes",
                raw(json!([salt, long_name, 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "field name with a control character",
                raw(json!([salt, "a\u{7}b", 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "field name _sd",
                raw(json!([salt, "_sd", 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "field name ...",
                raw(json!([salt, "...", 1])),
                Err(VerificationError::Disclosure),
            ),
            (
                "array element disclosure as a field",
                raw(json!([salt, "value"])),
                Err(VerificationError::Disclosure),
            ),
            (
                "field value carrying a digest marker",
                raw(json!([salt, "marked", {"_sd": ["x"]}])),
                Err(VerificationError::Disclosure),
            ),
        ];
        let (serialized, jwks, policy) = structured_sd_jwt_vc().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);
        for (name, replacement, expected) in field_cases {
            let reissued = reissued_replacing_disclosure(&jwt, &disclosures, 0, &replacement).await;
            assert_eq!(
                verify_sd_jwt_vc(reissued.as_bytes(), &jwks, &policy).map(|_| ()),
                expected,
                "field: {name}"
            );
        }
    }

    #[tokio::test]
    async fn sd_jwt_removed_digest_rejected() {
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let (jwt, _) = split_issued_sd_jwt(&serialized);

        // Withholding every disclosure leaves no output at all, which the
        // payload contract refuses, so stripping a credential bare is no way
        // to pass a policy.
        assert_eq!(
            verify_sd_jwt_vc(join_sd_jwt(&jwt, &[]).as_bytes(), &jwks, &policy),
            Err(VerificationError::Payload)
        );

        // A stripped trailing tilde is not a valid issued serialization.
        assert_eq!(
            verify_sd_jwt_vc(serialized.trim_end_matches('~').as_bytes(), &jwks, &policy),
            Err(VerificationError::MalformedJws)
        );
    }

    /// The name a disclosure carries, so a test can pick which one a holder
    /// withholds without depending on issuance order.
    fn disclosure_name(disclosure: &str) -> String {
        let decoded = URL_SAFE_NO_PAD
            .decode(disclosure)
            .expect("disclosure decodes");
        let members: Vec<Value> = serde_json::from_slice(&decoded).expect("disclosure parses");
        members[1].as_str().expect("disclosure name").to_owned()
    }

    /// The presented disclosures minus every one whose name is listed.
    fn withholding(disclosures: &[String], names: &[&str]) -> Vec<String> {
        disclosures
            .iter()
            .filter(|disclosure| !names.contains(&disclosure_name(disclosure).as_str()))
            .cloned()
            .collect()
    }

    const OPTIONAL_STATUS_CONCEPT: &str = "urn:example:optional-status";
    const BIRTH_CERTIFICATE_CONCEPT: &str = "urn:example:concept:birth-certificate";

    /// Evidence with one required boolean, one optional string, and one
    /// optional structured value of two fields, in that order.
    fn evidence_with_optional_outputs() -> Evidence {
        let mut evidence = fixture_evidence();
        evidence.supported_values.push(SupportedValue {
            provides_value_for: OPTIONAL_STATUS_CONCEPT.to_owned(),
            value: PublicValue::String("available".to_owned()),
        });
        evidence.supported_values.push(SupportedValue {
            provides_value_for: BIRTH_CERTIFICATE_CONCEPT.to_owned(),
            value: PublicValue::Structured(StructuredValue {
                form: StructuredValueForm::ReviewedStructuredValue,
                schema: "urn:example:schema:birth-certificate:v1".to_owned(),
                fields: BTreeMap::from([
                    ("dateOfBirth".to_owned(), json!("2000-05-23")),
                    ("familyName".to_owned(), json!("Smith")),
                ]),
            }),
        });
        evidence
    }

    /// The policy that makes every output but the first optional.
    fn policy_with_optional_outputs(evidence: &Evidence) -> EvidenceVerificationPolicy {
        let mut policy = policy_for(
            evidence,
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        );
        for output in &mut policy.expected_outputs[1..] {
            output.required = false;
        }
        policy
    }

    async fn issued_with_optional_outputs() -> (String, JwksDocument, Evidence) {
        let evidence = evidence_with_optional_outputs();
        let projections = BTreeMap::from([(
            BIRTH_CERTIFICATE_CONCEPT.to_owned(),
            "birthCertificate".to_owned(),
        )]);
        let signer = fixture_signer().await;
        let input =
            crate::sdjwt_vc::issuance_input(&evidence, None, &projections).expect("evidence maps");
        let serialized = signer
            .sign_sd_jwt_vc(input)
            .await
            .expect("SD-JWT VC serializes");
        let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        (serialized, jwks, evidence)
    }

    fn concepts_of(evidence: &Evidence) -> Vec<&str> {
        evidence
            .supported_values
            .iter()
            .map(|value| value.provides_value_for.as_str())
            .collect()
    }

    #[tokio::test]
    async fn a_presentation_may_withhold_an_optional_output() {
        let (serialized, jwks, evidence) = issued_with_optional_outputs().await;
        let policy = policy_with_optional_outputs(&evidence);
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);

        // Every disclosure presented: the complete credential still verifies
        // to exactly the issued evidence.
        assert_eq!(
            verify_sd_jwt_vc(serialized.as_bytes(), &jwks, &policy),
            Ok(evidence.clone())
        );

        // One optional top-level output withheld: it is absent from the
        // result, and nothing else changes.
        let presented = join_sd_jwt(&jwt, &withholding(&disclosures, &[OPTIONAL_STATUS_CONCEPT]));
        let verified = verify_sd_jwt_vc(presented.as_bytes(), &jwks, &policy)
            .expect("a withheld optional output does not fail verification");
        assert_eq!(
            concepts_of(&verified),
            vec!["urn:example:concept", BIRTH_CERTIFICATE_CONCEPT]
        );
        assert_eq!(verified.supported_values[1], evidence.supported_values[2]);

        // Every optional output withheld, whole structured value included.
        let presented = join_sd_jwt(
            &jwt,
            &withholding(
                &disclosures,
                &[OPTIONAL_STATUS_CONCEPT, "dateOfBirth", "familyName"],
            ),
        );
        let verified = verify_sd_jwt_vc(presented.as_bytes(), &jwks, &policy)
            .expect("only the required output remains");
        assert_eq!(concepts_of(&verified), vec!["urn:example:concept"]);
    }

    #[tokio::test]
    async fn a_presentation_withholding_a_required_output_is_refused() {
        let (serialized, jwks, evidence) = issued_with_optional_outputs().await;
        let policy = policy_with_optional_outputs(&evidence);
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);

        let presented = join_sd_jwt(&jwt, &withholding(&disclosures, &["urn:example:concept"]));
        assert_eq!(
            verify_sd_jwt_vc(presented.as_bytes(), &jwks, &policy),
            Err(VerificationError::Policy)
        );

        // The same holds when the policy requires a structured value whose
        // fields are withheld whole.
        let mut policy = policy_with_optional_outputs(&evidence);
        policy.expected_outputs[2].required = true;
        let presented = join_sd_jwt(
            &jwt,
            &withholding(&disclosures, &["dateOfBirth", "familyName"]),
        );
        assert_eq!(
            verify_sd_jwt_vc(presented.as_bytes(), &jwks, &policy),
            Err(VerificationError::Policy)
        );
    }

    #[tokio::test]
    async fn a_presented_output_still_has_to_match_its_declared_form() {
        let (serialized, jwks, evidence) = issued_with_optional_outputs().await;
        let mut policy = policy_with_optional_outputs(&evidence);
        policy.expected_outputs[1].form = ExpectedValueForm::Boolean;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);

        // Presented, the optional output is held to its form.
        assert_eq!(
            verify_sd_jwt_vc(serialized.as_bytes(), &jwks, &policy),
            Err(VerificationError::Policy)
        );
        // Withheld, it is simply absent.
        let presented = join_sd_jwt(&jwt, &withholding(&disclosures, &[OPTIONAL_STATUS_CONCEPT]));
        assert!(verify_sd_jwt_vc(presented.as_bytes(), &jwks, &policy).is_ok());
    }

    #[tokio::test]
    async fn a_structured_value_is_disclosed_whole_or_not_at_all() {
        let (serialized, jwks, evidence) = issued_with_optional_outputs().await;
        let policy = policy_with_optional_outputs(&evidence);
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);

        for withheld_field in ["dateOfBirth", "familyName"] {
            let presented = join_sd_jwt(&jwt, &withholding(&disclosures, &[withheld_field]));
            assert_eq!(
                verify_sd_jwt_vc(presented.as_bytes(), &jwks, &policy),
                Err(VerificationError::Disclosure),
                "a structured value missing {withheld_field} must be refused, not shortened"
            );
        }
    }

    #[tokio::test]
    async fn withholding_does_not_relax_the_other_disclosure_checks() {
        let (serialized, jwks, evidence) = issued_with_optional_outputs().await;
        let policy = policy_with_optional_outputs(&evidence);
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);
        let subset = withholding(&disclosures, &[OPTIONAL_STATUS_CONCEPT]);

        // A repeated disclosure.
        let mut repeated = subset.clone();
        repeated.push(subset[0].clone());
        assert_eq!(
            verify_sd_jwt_vc(join_sd_jwt(&jwt, &repeated).as_bytes(), &jwks, &policy),
            Err(VerificationError::Disclosure)
        );

        // A disclosure no signed digest refers to.
        let mut unreferenced = subset;
        unreferenced.push(encode_disclosure(
            &URL_SAFE_NO_PAD.encode([0u8; 16]),
            "urn:example:extra-concept",
            json!(true),
        ));
        assert_eq!(
            verify_sd_jwt_vc(join_sd_jwt(&jwt, &unreferenced).as_bytes(), &jwks, &policy),
            Err(VerificationError::Disclosure)
        );
    }

    /// The key-binding JWT covers the disclosures actually presented, so a
    /// holder cannot sign over the complete credential and then drop
    /// disclosures, and a subset signed as presented verifies.
    #[tokio::test]
    async fn a_holder_bound_presentation_may_withhold_an_optional_output() {
        let mut evidence = holder_bound_evidence();
        evidence.supported_values.push(SupportedValue {
            provides_value_for: OPTIONAL_STATUS_CONCEPT.to_owned(),
            value: PublicValue::String("available".to_owned()),
        });
        let signer = fixture_signer().await;
        let input = crate::sdjwt_vc::issuance_input(
            &evidence,
            Some(&holder_public_key()),
            &BTreeMap::new(),
        )
        .expect("evidence maps");
        let issued = signer
            .sign_sd_jwt_vc(input)
            .await
            .expect("SD-JWT VC serializes");
        let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        let mut policy = holder_bound_policy();
        policy.expected_outputs.push(ExpectedOutput {
            handle: "optional-status".to_owned(),
            concept: OPTIONAL_STATUS_CONCEPT.to_owned(),
            required: false,
            form: ExpectedValueForm::String,
        });
        let (jwt, disclosures) = split_issued_sd_jwt(&issued);
        let subset = join_sd_jwt(&jwt, &withholding(&disclosures, &[OPTIONAL_STATUS_CONCEPT]));

        // Signed over the subset as presented.
        let verified = verify_sd_jwt_vc_presentation(
            valid_presentation(&subset).await.as_bytes(),
            &jwks,
            &policy,
        )
        .expect("a subset presentation signed as presented verifies");
        assert_eq!(concepts_of(&verified), vec!["urn:example:concept"]);

        // Signed over the complete credential, then presented as a subset.
        let claims = key_binding_claims(&issued, verification_instant().timestamp());
        let forged = present(
            &subset,
            &key_binding_header(),
            &serde_json::to_vec(&claims).expect("claims serialize"),
            HOLDER_PRIVATE_JWK,
        )
        .await;
        assert_eq!(
            verify_sd_jwt_vc_presentation(forged.as_bytes(), &jwks, &policy),
            Err(VerificationError::KeyBinding)
        );
    }

    #[tokio::test]
    async fn sd_jwt_payload_modification_rejected() {
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);
        let mut claims = sd_jwt_claims(&jwt);
        claims.insert(
            "audience".to_owned(),
            json!("urn:example:other-relying-party"),
        );
        let replacement =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims serialize"));
        let mutated = replace_segment(&jwt, 1, &replacement);

        assert_eq!(
            verify_sd_jwt_vc(
                join_sd_jwt(&mutated, &disclosures).as_bytes(),
                &jwks,
                &policy
            ),
            Err(VerificationError::Signature)
        );
    }

    #[tokio::test]
    async fn sd_jwt_protected_header_modification_rejected() {
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);

        for header in [
            json!({"alg": "none", "kid": KEY_ID, "typ": EVIDENCE_SD_JWT_VC_TYP}),
            json!({"alg": "ES256", "kid": KEY_ID, "typ": "JWT"}),
            json!({"alg": "ES256", "kid": KEY_ID, "typ": EVIDENCE_SD_JWT_VC_TYP, "jwk": {"kty": "EC"}}),
        ] {
            let replacement =
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header serializes"));
            let mutated = replace_segment(&jwt, 0, &replacement);
            assert_eq!(
                verify_sd_jwt_vc(
                    join_sd_jwt(&mutated, &disclosures).as_bytes(),
                    &jwks,
                    &policy
                ),
                Err(VerificationError::ProtectedHeader)
            );
        }
    }

    #[tokio::test]
    async fn sd_jwt_unknown_kid_rejected() {
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);
        let header = json!({
            "alg": "ES256",
            "kid": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "typ": EVIDENCE_SD_JWT_VC_TYP
        });
        let replacement =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header serializes"));
        let mutated = replace_segment(&jwt, 0, &replacement);

        assert_eq!(
            verify_sd_jwt_vc(
                join_sd_jwt(&mutated, &disclosures).as_bytes(),
                &jwks,
                &policy
            ),
            Err(VerificationError::Key)
        );
    }

    /// Sign the text `header.payload` exactly as given, so a test can present a
    /// segment no serializer would produce while the signature stays authentic.
    async fn sign_segments(header_segment: &str, payload_segment: &str) -> String {
        let private = PrivateJwk::parse(PRIVATE_JWK).expect("key parses");
        let signer = LocalJwkSigner::new(private).expect("signer builds");
        let signing_input = format!("{header_segment}.{payload_segment}");
        let signature = signer
            .sign(signing_input.as_bytes())
            .await
            .expect("the test key signs");
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    /// Every way the issuer JWS of an SD-JWT VC can be malformed at the
    /// compact-serialization level, with the one failure class each draws.
    /// Each row isolates one fault: the other segments are authentic.
    #[tokio::test]
    async fn the_issuer_jws_refuses_each_malformed_serialization_with_its_failure_class() {
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&serialized);
        let segments: Vec<&str> = jwt.split('.').collect();
        let (header, payload, signature) = (segments[0], segments[1], segments[2]);
        let good_header = json!({"alg": "ES256", "kid": KEY_ID, "typ": EVIDENCE_SD_JWT_VC_TYP});
        let encode = |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap());
        let with_member = |name: &str, value: Value| {
            let mut header = good_header.clone();
            header[name] = value;
            encode(&header)
        };
        let padded_header = |decoded_bytes: usize| {
            let mut bytes = serde_json::to_vec(&good_header).unwrap();
            bytes.resize(decoded_bytes, b' ');
            URL_SAFE_NO_PAD.encode(bytes)
        };
        let signed_payload = |decoded_bytes: usize| {
            let mut bytes = serde_json::to_vec(&sd_jwt_claims(&jwt)).unwrap();
            bytes.resize(decoded_bytes, b' ');
            URL_SAFE_NO_PAD.encode(bytes)
        };
        let header_segment = encode(&good_header);

        let cases: Vec<(&str, String, Result<(), VerificationError>)> = vec![
            (
                "two segments",
                format!("{header}.{payload}"),
                Err(VerificationError::MalformedJws),
            ),
            (
                "four segments",
                format!("{jwt}.extra"),
                Err(VerificationError::MalformedJws),
            ),
            (
                "empty header segment",
                format!(".{payload}.{signature}"),
                Err(VerificationError::MalformedJws),
            ),
            (
                "header segment not base64url",
                format!("!!!.{payload}.{signature}"),
                Err(VerificationError::MalformedJws),
            ),
            (
                "header not JSON",
                format!(
                    "{}.{payload}.{signature}",
                    URL_SAFE_NO_PAD.encode("not json")
                ),
                Err(VerificationError::ProtectedHeader),
            ),
            (
                "header repeats a member",
                format!(
                    "{}.{payload}.{signature}",
                    URL_SAFE_NO_PAD.encode(format!(
                        r#"{{"alg":"ES256","alg":"ES256","kid":"{KEY_ID}","typ":"{EVIDENCE_SD_JWT_VC_TYP}"}}"#
                    ))
                ),
                Err(VerificationError::ProtectedHeader),
            ),
            (
                "header is an array",
                format!("{}.{payload}.{signature}", encode(&json!([1, 2]))),
                Err(VerificationError::ProtectedHeader),
            ),
            (
                "header at the ceiling",
                sign_segments(&padded_header(MAX_PROTECTED_BYTES), payload).await,
                Ok(()),
            ),
            (
                "header past the ceiling",
                format!(
                    "{}.{payload}.{signature}",
                    padded_header(MAX_PROTECTED_BYTES + 1)
                ),
                Err(VerificationError::MalformedJws),
            ),
            (
                "critical header member",
                format!(
                    "{}.{payload}.{signature}",
                    with_member("crit", json!(["exp"]))
                ),
                Err(VerificationError::ProtectedHeader),
            ),
            (
                "unencoded-payload header member",
                format!(
                    "{}.{payload}.{signature}",
                    with_member("b64", json!(false))
                ),
                Err(VerificationError::ProtectedHeader),
            ),
            (
                "empty signature segment",
                format!("{header}.{payload}."),
                Err(VerificationError::MalformedJws),
            ),
            (
                "signature segment not base64url",
                format!("{header}.{payload}.!!!"),
                Err(VerificationError::MalformedJws),
            ),
            (
                "signature segment past the signature size",
                format!(
                    "{header}.{payload}.{}",
                    URL_SAFE_NO_PAD.encode(vec![7u8; 2000])
                ),
                Err(VerificationError::MalformedJws),
            ),
            (
                "signature segment past the ceiling",
                format!(
                    "{header}.{payload}.{}",
                    URL_SAFE_NO_PAD.encode(vec![7u8; MAX_PROTECTED_BYTES + 1])
                ),
                Err(VerificationError::MalformedJws),
            ),
            (
                "signed payload not base64url",
                sign_segments(&header_segment, "!!!").await,
                Err(VerificationError::MalformedJws),
            ),
            (
                "signed payload empty",
                sign_segments(&header_segment, "").await,
                Err(VerificationError::Payload),
            ),
            (
                "signed payload not JSON",
                sign_segments(&header_segment, &URL_SAFE_NO_PAD.encode("not json")).await,
                Err(VerificationError::Payload),
            ),
            (
                "signed payload is an array",
                sign_segments(&header_segment, &encode(&json!([1]))).await,
                Err(VerificationError::Payload),
            ),
            (
                "signed payload at the ceiling",
                sign_segments(&header_segment, &signed_payload(MAX_PAYLOAD_BYTES)).await,
                Ok(()),
            ),
            (
                "signed payload past the ceiling",
                sign_segments(&header_segment, &signed_payload(MAX_PAYLOAD_BYTES + 1)).await,
                Err(VerificationError::MalformedJws),
            ),
        ];
        for (name, mutated, expected) in cases {
            assert_eq!(
                verify_sd_jwt_vc(
                    join_sd_jwt(&mutated, &disclosures).as_bytes(),
                    &jwks,
                    &policy
                )
                .map(|_| ()),
                expected,
                "{name}"
            );
        }
    }

    fn generated_public_jwk() -> PublicJwk {
        let signing_key = p256::ecdsa::SigningKey::generate();
        let point = signing_key.verifying_key().to_sec1_point(false);
        let mut key = PublicJwk {
            kty: "EC".to_owned(),
            kid: None,
            alg: Some("ES256".to_owned()),
            crv: Some("P-256".to_owned()),
            x: point.x().map(|x| URL_SAFE_NO_PAD.encode(x)),
            y: point.y().map(|y| URL_SAFE_NO_PAD.encode(y)),
            n: None,
            e: None,
        };
        key.kid = Some(key.jkt().expect("thumbprint computes"));
        key
    }

    #[tokio::test]
    async fn sd_jwt_prohibited_claim_rejected() {
        let signer = fixture_signer().await;
        let evidence = fixture_evidence();
        let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        let policy = policy_for(
            &evidence,
            "2026-08-02T12:00:00Z".parse().expect("time parses"),
        );

        for (name, value) in [
            (
                "status",
                json!({"status_list": {"uri": "https://example.test/status"}}),
            ),
            ("aud", json!("urn:example:relying-party")),
            ("nbf", json!(1_785_662_100_i64)),
            ("selector", json!({"profile": "national-identifier"})),
        ] {
            let mut input = crate::sdjwt_vc::issuance_input(&evidence, None, &BTreeMap::new())
                .expect("evidence maps");
            if name == "status" {
                input.status = Some(value.clone());
            } else {
                input.public_claims.insert(name.to_owned(), value.clone());
            }
            let Ok(serialized) = signer.sign_sd_jwt_vc(input).await else {
                // The issuer refuses reserved claim names outright, which is a
                // stronger outcome than verifier rejection.
                continue;
            };
            assert_eq!(
                verify_sd_jwt_vc(serialized.as_bytes(), &jwks, &policy),
                Err(VerificationError::Payload),
                "{name} must never be published"
            );
        }
    }

    #[tokio::test]
    async fn sd_jwt_rejected_by_flattened_jws_verifier() {
        let (serialized, jwks, policy) = issued_sd_jwt_vc().await;
        assert_eq!(
            verify_flattened_jws(serialized.as_bytes(), &jwks, &policy),
            Err(VerificationError::MalformedJws)
        );

        // The reverse also holds: a flattened JWS is not an SD-JWT VC.
        let (jws, _, _) = signed_fixture().await;
        assert_eq!(
            verify_sd_jwt_vc(&jws, &jwks, &policy),
            Err(VerificationError::MalformedJws)
        );
    }

    /// The shared crypto crate can sign with ES384 and RS384 so a deployment
    /// can authenticate to a source that requires them. An Evidence response is
    /// a different contract: it is ES256 only, on both wire formats, in the
    /// header it states and in the key set a relying party pins.
    #[tokio::test]
    async fn an_evidence_response_is_refused_when_it_states_or_uses_es384_or_rs384() {
        let wider = PrivateJwk::parse(P384_PRIVATE_JWK).expect("P-384 test key parses");
        assert_eq!(
            wider
                .algorithm()
                .expect("the P-384 key states its algorithm"),
            SigningAlgorithm::Es384,
            "the crypto crate must sign ES384 for this test to prove anything"
        );

        let evidence = fixture_evidence();
        let (_, jwks, policy) = signed_fixture().await;

        // Claiming a wider algorithm over a signature the trusted ES256 key
        // really produced is refused before the key set is consulted.
        for alg in ["ES384", "RS384"] {
            let header = json!({
                "alg": alg,
                "kid": KEY_ID,
                "typ": EVIDENCE_JWS_TYP,
                "cty": EVIDENCE_JWS_CTY
            });
            let (serialized, _) = sign_with_protected_header(PRIVATE_JWK, header, &evidence).await;
            assert_eq!(
                verify_flattened_jws(&serialized, &jwks, &policy),
                Err(VerificationError::ProtectedHeader),
                "{alg}"
            );
        }

        // A response genuinely signed with a P-384 key, published as its own
        // trusted key. The fixture builder refuses to publish that key at all,
        // so the key set is assembled by hand to reach the verifier itself.
        let published = wider.public();
        let wider_kid = published.jkt().expect("P-384 thumbprint computes");
        assert!(
            jwks_document(published.clone(), []).is_err(),
            "publishing a non-ES256 Evidence key must stay impossible"
        );
        let wider_jwks = JwksDocument {
            keys: vec![serde_json::to_value(&published).expect("P-384 public key serializes")],
        };
        for (alg, expected) in [
            ("ES384", VerificationError::ProtectedHeader),
            ("ES256", VerificationError::Key),
        ] {
            let header = json!({
                "alg": alg,
                "kid": wider_kid,
                "typ": EVIDENCE_JWS_TYP,
                "cty": EVIDENCE_JWS_CTY
            });
            let (serialized, _) =
                sign_with_protected_header(P384_PRIVATE_JWK, header, &evidence).await;
            assert_eq!(
                verify_flattened_jws(&serialized, &wider_jwks, &policy),
                Err(expected),
                "{alg}"
            );
        }

        // The issuing side refuses the same key, so no ES384 response is
        // produced in the first place.
        let provider: Arc<dyn SigningProvider> = Arc::new(
            LocalJwkSigner::new(PrivateJwk::parse(P384_PRIVATE_JWK).expect("P-384 key parses"))
                .expect("P-384 signer builds"),
        );
        assert!(EvidenceSigner::initialize(provider, &wider_kid)
            .await
            .is_err());

        // The SD-JWT VC encoding of the same response holds the same line.
        let (sd_jwt, sd_jwks, sd_policy) = issued_sd_jwt_vc().await;
        let parsed = split_sd_jwt(&sd_jwt, false).expect("an issued credential splits");
        let jwt = parsed.jwt;
        let disclosures: Vec<String> = parsed
            .encoded_disclosures
            .iter()
            .map(|disclosure| (*disclosure).to_owned())
            .collect();
        for alg in ["ES384", "RS384"] {
            let header = json!({"alg": alg, "kid": KEY_ID, "typ": EVIDENCE_SD_JWT_VC_TYP});
            let replacement =
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header serializes"));
            let mutated = replace_segment(jwt, 0, &replacement);
            assert_eq!(
                verify_sd_jwt_vc(
                    join_sd_jwt(&mutated, &disclosures).as_bytes(),
                    &sd_jwks,
                    &sd_policy
                ),
                Err(VerificationError::ProtectedHeader),
                "{alg}"
            );
        }
    }

    /// The discriminant is what a binding, a metric label, or a caller's own
    /// branch reads, so every variant has one and no two share it.
    #[test]
    fn every_verification_failure_reports_its_own_stable_kind() {
        let cases = [
            (VerificationError::MalformedJws, "malformed-jws"),
            (VerificationError::ProtectedHeader, "protected-header"),
            (VerificationError::Key, "key"),
            (VerificationError::Signature, "signature"),
            (VerificationError::Payload, "payload"),
            (VerificationError::Policy, "policy"),
            (VerificationError::Time, "time"),
            (VerificationError::Disclosure, "disclosure"),
            (VerificationError::KeyBinding, "key-binding"),
        ];
        for (error, kind) in &cases {
            assert_eq!(error.kind(), *kind, "{error}");
        }
        let kinds: BTreeSet<&str> = cases.iter().map(|(error, _)| error.kind()).collect();
        assert_eq!(kinds.len(), cases.len(), "two variants share a kind");
    }

    /// The audience the fixture relying party put in the challenge it issued.
    const KEY_BINDING_AUDIENCE: &str = "urn:example:relying-party";
    /// The challenge the fixture relying party issued and retained. Comparing
    /// it is not consuming it, so every test below may present it again.
    const KEY_BINDING_NONCE: &str = "QH-fpo3GJG9ksxAJeee7wQqpaRCkly8q-ltiG5QQmSk";
    /// A second key pair standing in for a holder's own key. No deployment ever
    /// holds a holder private key; this is a test keypair and nothing else.
    const HOLDER_PRIVATE_JWK: &str = RETIRED_PRIVATE_JWK;

    /// The public half of [`HOLDER_PRIVATE_JWK`], as a credential's `cnf` key.
    pub(super) fn holder_public_key() -> HolderPublicKey {
        HolderPublicKey {
            kty: "EC".to_owned(),
            crv: "P-256".to_owned(),
            x: "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY".to_owned(),
            y: "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU".to_owned(),
            alg: Some("ES256".to_owned()),
            kid: None,
        }
    }

    /// The same fixture assertion under the holder-bound mode: no audience and
    /// no request nonce, because it names no relying party.
    pub(super) fn holder_bound_evidence() -> Evidence {
        let mut evidence = fixture_evidence();
        evidence.subject_binding = SubjectBindingMode::HolderBound;
        evidence.audience = None;
        evidence.request_nonce = None;
        evidence
    }

    /// The same key as [`holder_public_key`] with the algorithm member the
    /// request contract lets a caller omit.
    fn holder_public_key_without_stated_algorithm() -> HolderPublicKey {
        HolderPublicKey {
            alg: None,
            ..holder_public_key()
        }
    }

    /// Issue the holder-bound fixture as an SD-JWT VC confirming the test
    /// holder key. The result is the issued credential, which ends with the
    /// trailing tilde that marks the absence of a key-binding JWT.
    async fn issued_holder_bound_credential() -> (String, JwksDocument) {
        issued_holder_bound_credential_confirming(&holder_public_key()).await
    }

    /// The same issuance over a caller-supplied confirmation key, so a test can
    /// state the key the credential confirms.
    async fn issued_holder_bound_credential_confirming(
        holder_key: &HolderPublicKey,
    ) -> (String, JwksDocument) {
        let signer = fixture_signer().await;
        let input = crate::sdjwt_vc::issuance_input(
            &holder_bound_evidence(),
            Some(holder_key),
            &BTreeMap::new(),
        )
        .expect("evidence maps");
        let serialized = signer
            .sign_sd_jwt_vc(input)
            .await
            .expect("SD-JWT VC serializes");
        let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        (serialized, jwks)
    }

    const VERIFICATION_INSTANT: &str = "2026-08-02T12:00:00Z";

    pub(super) fn verification_instant() -> DateTime<Utc> {
        VERIFICATION_INSTANT.parse().expect("time parses")
    }

    pub(super) fn holder_bound_policy_document() -> HolderBoundPresentationPolicyDocument {
        let evidence = holder_bound_evidence();
        HolderBoundPresentationPolicyDocument {
            api_version: Default::default(),
            kind: Default::default(),
            subject_binding: HolderBoundDeclaration::HolderBound,
            expected_assurance_profile: evidence.assurance_profile,
            issued_by: evidence.issued_by.clone(),
            provided_by: evidence.provided_by.clone(),
            requirement: evidence.supports_requirement.clone(),
            evidence_type: evidence.is_conformant_to.clone(),
            expected_issuance_purpose: evidence.purpose.clone(),
            configuration_revision: evidence.configuration_revision.clone(),
            expected_subjects: evidence
                .subjects
                .iter()
                .map(|subject| ExpectedSubjectDocument {
                    role: subject.role.clone(),
                    binding: subject.binding.clone(),
                })
                .collect(),
            expected_outputs: vec![ExpectedOutputDocument {
                handle: "concept".to_owned(),
                concept: "urn:example:concept".to_owned(),
                required: true,
                form: ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Boolean),
            }],
            revoked_key_ids: Vec::new(),
            accepted_channels: default_accepted_channels(),
            maximum_credential_age_seconds: None,
            maximum_assertion_lifetime_seconds: 48 * 60 * 60,
            key_binding_audience: KEY_BINDING_AUDIENCE.to_owned(),
            key_binding_nonce: KEY_BINDING_NONCE.to_owned(),
            maximum_key_binding_age_seconds: 300,
            clock_skew_seconds: 30,
            expected_holder_key_thumbprint: None,
            credential_status: None,
        }
    }

    fn holder_bound_policy() -> HolderBoundPresentationPolicy {
        holder_bound_policy_document()
            .try_into_policy(verification_instant())
            .expect("the fixture policy states bounds the contract allows")
    }

    /// Sign one compact JWT over caller-supplied header and payload bytes. The
    /// payload arrives as bytes so a test can present a body no serializer
    /// would produce, such as one carrying a repeated member.
    pub(super) async fn sign_compact_jwt(
        header: &Value,
        payload: &[u8],
        private_jwk: &str,
    ) -> String {
        let private = PrivateJwk::parse(private_jwk).expect("key parses");
        let signer = LocalJwkSigner::new(private).expect("signer builds");
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header serializes")),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let signature = signer
            .sign(signing_input.as_bytes())
            .await
            .expect("the test key signs");
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn key_binding_header() -> Value {
        json!({"alg": "ES256", "typ": "kb+jwt"})
    }

    /// The four members RFC 9901 section 4.3 permits, over one presentation
    /// prefix. `sd_hash_input` is the presentation up to and including its last
    /// tilde, which for a complete Version 1 credential is the issued
    /// serialization itself.
    fn key_binding_claims(sd_hash_input: &str, iat: i64) -> Value {
        json!({
            "nonce": KEY_BINDING_NONCE,
            "aud": KEY_BINDING_AUDIENCE,
            "iat": iat,
            "sd_hash": URL_SAFE_NO_PAD.encode(presentation_disclosure_hash(sd_hash_input)),
        })
    }

    /// Append a key-binding JWT built from the given header and payload bytes,
    /// producing the compact presentation the verifier reads.
    async fn present(issued: &str, header: &Value, payload: &[u8], private_jwk: &str) -> String {
        format!(
            "{issued}{}",
            sign_compact_jwt(header, payload, private_jwk).await
        )
    }

    /// The presentation a well-behaved holder produces.
    pub(super) async fn valid_presentation(issued: &str) -> String {
        let claims = key_binding_claims(issued, verification_instant().timestamp());
        present(
            issued,
            &key_binding_header(),
            &serde_json::to_vec(&claims).expect("claims serialize"),
            HOLDER_PRIVATE_JWK,
        )
        .await
    }

    /// The bounds this crate enforces for a holder-bound presentation are the
    /// holder-bound contract's, not a second opinion about them.
    #[test]
    fn the_enforced_holder_bound_bounds_are_the_contract_bounds() {
        let contract: serde_norway::Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/contracts/holder-bound-verification-policy.schema.yaml"
        ))
        .expect("the holder-bound verification policy contract is YAML");
        let bound = |field: &str, bound: &str| -> u64 {
            serde_norway::from_value(contract["properties"][field][bound].clone())
                .unwrap_or_else(|error| panic!("the contract states {field} {bound}: {error}"))
        };
        assert_eq!(
            bound("maximumAssertionLifetimeSeconds", "minimum"),
            MINIMUM_ASSERTION_LIFETIME_SECONDS
        );
        assert_eq!(
            bound("maximumAssertionLifetimeSeconds", "maximum"),
            MAXIMUM_ASSERTION_LIFETIME_SECONDS
        );
        assert_eq!(bound("clockSkewSeconds", "minimum"), 0);
        assert_eq!(
            bound("clockSkewSeconds", "maximum"),
            MAXIMUM_CLOCK_SKEW_SECONDS
        );
        assert_eq!(
            bound("maximumKeyBindingAgeSeconds", "minimum"),
            MINIMUM_KEY_BINDING_AGE_SECONDS
        );
        assert_eq!(
            bound("maximumKeyBindingAgeSeconds", "maximum"),
            MAXIMUM_KEY_BINDING_AGE_SECONDS
        );

        let list = &contract["$defs"]["expected-form"]["oneOf"][7]["properties"];
        let list_bound = |field: &str, bound: &str| -> usize {
            serde_norway::from_value(list[field][bound].clone())
                .unwrap_or_else(|error| panic!("the contract states {field} {bound}: {error}"))
        };
        for field in ["minimumItems", "maximumItems"] {
            assert_eq!(list_bound(field, "minimum"), MINIMUM_EXPECTED_LIST_ITEMS);
            assert_eq!(list_bound(field, "maximum"), MAXIMUM_EXPECTED_LIST_ITEMS);
        }

        // The document states its mode rather than having it inferred, and the
        // Rust type mirrors that as a one-variant declaration.
        assert_eq!(
            contract["properties"]["subjectBinding"]["const"]
                .as_str()
                .expect("the contract states the binding mode"),
            "holder-bound"
        );
    }

    /// A ninth failure class is a change to the operator-facing vocabulary, so
    /// both policy documents publish the same list and it is the list this
    /// crate can produce.
    #[test]
    fn both_policy_contracts_publish_the_same_failure_classes() {
        let classes = |bytes: &[u8]| -> Vec<String> {
            let contract: serde_norway::Value =
                serde_norway::from_slice(bytes).expect("the contract is YAML");
            serde_norway::from_value(contract["output"]["classes"].clone())
                .expect("the contract states its failure classes")
        };
        let audience_scoped = classes(include_bytes!(
            "../../../products/evidence/contracts/verification-policy.schema.yaml"
        ));
        let holder_bound = classes(include_bytes!(
            "../../../products/evidence/contracts/holder-bound-verification-policy.schema.yaml"
        ));
        assert_eq!(audience_scoped, holder_bound);
        assert!(holder_bound.iter().any(|class| class == "key-binding"));
        assert_eq!(holder_bound.len(), 9);
    }

    /// A policy document stating a key-binding age the contract forbids is an
    /// unusable input rather than an unsatisfied expectation, so reading it
    /// refuses it.
    #[test]
    fn a_holder_bound_document_stating_a_forbidden_key_binding_age_is_refused_when_read() {
        for forbidden in [
            MINIMUM_KEY_BINDING_AGE_SECONDS - 1,
            MAXIMUM_KEY_BINDING_AGE_SECONDS + 1,
        ] {
            let mut document = holder_bound_policy_document();
            document.maximum_key_binding_age_seconds = forbidden;
            let bytes = serde_json::to_vec(&document).expect("the document serializes");
            serde_json::from_slice::<HolderBoundPresentationPolicyDocument>(&bytes)
                .expect_err("a document outside the contract bounds is refused");
            assert_eq!(
                document
                    .try_into_policy(verification_instant())
                    .unwrap_err(),
                PolicyBoundsError::KeyBindingAge(forbidden)
            );
        }
    }

    /// Naming an input states its shape. A credential ends with the trailing
    /// tilde and a presentation does not, so the two rules are mutually
    /// exclusive and neither entry point can read the other's bytes.
    #[tokio::test]
    async fn the_trailing_tilde_selects_which_serialization_was_named() {
        let (issued, _) = issued_holder_bound_credential().await;
        let presentation = valid_presentation(&issued).await;

        let credential = split_sd_jwt(&issued, false).expect("an issued credential splits");
        assert!(credential.key_binding.is_none());
        assert_eq!(credential.sd_hash_input, issued);
        assert!(!credential.encoded_disclosures.is_empty());

        let presented = split_sd_jwt(&presentation, true).expect("a presentation splits");
        assert_eq!(presented.jwt, credential.jwt);
        assert_eq!(
            presented.encoded_disclosures,
            credential.encoded_disclosures
        );
        // Section 4.3.1 hashes the presentation up to and including the last
        // tilde, which for a complete credential is the issued serialization.
        assert_eq!(presented.sd_hash_input, issued);
        assert!(presented.key_binding.is_some());

        // Neither shape satisfies the other's rule.
        assert_eq!(
            split_sd_jwt(&issued, true).map(|_| ()),
            Err(VerificationError::KeyBinding)
        );
        assert_eq!(
            split_sd_jwt(&presentation, false).map(|_| ()),
            Err(VerificationError::MalformedJws)
        );
    }

    #[tokio::test]
    async fn a_holder_bound_credential_carries_exactly_the_documented_members() {
        let (issued, _) = issued_holder_bound_credential().await;
        let (jwt, disclosures) = split_issued_sd_jwt(&issued);
        let claims = sd_jwt_claims(&jwt);
        assert_eq!(
            claims.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "_sd",
                "_sd_alg",
                "assuranceProfile",
                "cnf",
                "configurationRevision",
                "exp",
                "iat",
                "id",
                "iss",
                "issuedBy",
                "jti",
                "observedAt",
                "providedBy",
                "purpose",
                "sub",
                "subjectBinding",
                "subjects",
                "supportsRequirement",
                "vct",
            ])
        );
        assert!(claims["id"] == claims["jti"]);
        assert!(claims["providedBy"] == claims["iss"]);
        assert!(claims["sub"] == claims["subjects"][0]["binding"]);

        assert_eq!(disclosures.len(), 1);
        assert!(disclosure_name(&disclosures[0]) == "urn:example:concept");
        let protected = jwt.split_once('.').expect("protected header").0;
        let decoded = URL_SAFE_NO_PAD.decode(protected).expect("header decodes");
        let header: Map<String, Value> = serde_json::from_slice(&decoded).expect("header parses");
        assert_eq!(
            header.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(["alg", "kid", "typ"])
        );
    }

    #[tokio::test]
    async fn a_credential_issued_before_this_change_still_verifies() {
        // Captured once from issued_holder_bound_credential before wallet display metadata.
        // Keep the issuer signature and disclosures fixed across changes to the mapper.
        const ISSUED: &str = "eyJhbGciOiJFUzI1NiIsImtpZCI6Il9Ra1B3ZVJqTVp4bUlIbno3djh0ajNjb1RLeC05MEwyTFJzWmJrZVBfQm8iLCJ0eXAiOiJkYytzZC1qd3QifQ.eyJfc2QiOlsiaGdYNXVNZVQwb0V5X0VqUUVPYlNxUVp6Mklqd0NNN09zTGVVanNxRDZGayJdLCJfc2RfYWxnIjoic2hhLTI1NiIsImFzc3VyYW5jZVByb2ZpbGUiOiJldmlkZW5jZS1ncmFkZSIsImNuZiI6eyJqd2siOnsiYWxnIjoiRVMyNTYiLCJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6ImF4ZlI4dUVzUWtmNHZPYmxZNlJBOG5jRGZZRXQ2ek9nOUtFNVJkaVl3cFkiLCJ5IjoiVC1OQzR2NGFmNXVPNS10S2ZBLWVGaXZPTTFkck1WN095N1pBYURlX1VmVSJ9fSwiY29uZmlndXJhdGlvblJldmlzaW9uIjoic2hhMjU2OjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiLCJleHAiOjE3ODU3MTUyMDAsImlhdCI6MTc4NTYyODgwMCwiaWQiOiJ1cm46dWxpZDowMUsxRVhBTVBMRTAwMDAwMDAwMDAwMDAwMDAiLCJpc3MiOiJ1cm46ZXhhbXBsZTpwcm92aWRlciIsImlzc3VlZEJ5IjoidXJuOmV4YW1wbGU6aXNzdWVyIiwianRpIjoidXJuOnVsaWQ6MDFLMUVYQU1QTEUwMDAwMDAwMDAwMDAwMDAwIiwib2JzZXJ2ZWRBdCI6IjIwMjYtMDgtMDJUMDA6MDA6MDBaIiwicHJvdmlkZWRCeSI6InVybjpleGFtcGxlOnByb3ZpZGVyIiwicHVycG9zZSI6ImNhc2V3b3JrIiwic3ViIjoidXJuOmV2aWRlbmNlOnN1YmplY3Q6djFfQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQSIsInN1YmplY3RCaW5kaW5nIjoiaG9sZGVyLWJvdW5kIiwic3ViamVjdHMiOlt7ImJpbmRpbmciOiJ1cm46ZXZpZGVuY2U6c3ViamVjdDp2MV9BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIiwicm9sZSI6InN1YmplY3QifV0sInN1cHBvcnRzUmVxdWlyZW1lbnQiOiJ1cm46ZXhhbXBsZTpyZXF1aXJlbWVudDp2MSIsInZjdCI6InVybjpleGFtcGxlOnR5cGU6djEifQ.6iEl50g6zS32foL_ZL7XZ28fuFeXlc3tuMLft8kjGUtuS3pdT8SQHMk7P6AZfBMiVCaIqHdxD0rWg7qXF77qjA~WyJIaVNLS2ZqZW9VcjBmalpkR2dOeUJBIiwidXJuOmV4YW1wbGU6Y29uY2VwdCIsZmFsc2Vd~";
        let jwks = jwks_document(fixture_signer().await.public_jwk(), []).expect("JWKS builds");
        let presentation = valid_presentation(ISSUED).await;
        let evidence =
            verify_sd_jwt_vc_presentation(presentation.as_bytes(), &jwks, &holder_bound_policy())
                .expect("the stored credential verifies with a fresh holder proof");
        assert_eq!(evidence, holder_bound_evidence());
    }

    #[tokio::test]
    async fn a_holder_bound_presentation_verifies_under_its_own_policy() {
        let (issued, jwks) = issued_holder_bound_credential().await;
        let presentation = valid_presentation(&issued).await;

        let evidence =
            verify_sd_jwt_vc_presentation(presentation.as_bytes(), &jwks, &holder_bound_policy())
                .expect("the presentation verifies");
        assert_eq!(evidence, holder_bound_evidence());

        // Comparing the challenge is not consuming it: the same stored
        // presentation verifies again against the same stateless policy.
        assert!(verify_sd_jwt_vc_presentation(
            presentation.as_bytes(),
            &jwks,
            &holder_bound_policy()
        )
        .is_ok());
    }

    /// The request contract makes the holder key's algorithm optional and the
    /// profile accepts exactly one, so omitting it names the same key under the
    /// same algorithm. A credential confirming such a key is presentable, and
    /// its subject binding is the one a stated algorithm produces.
    #[tokio::test]
    async fn a_confirmed_holder_key_without_a_stated_algorithm_is_presentable() {
        let holder_key = holder_public_key_without_stated_algorithm();
        let (issued, jwks) = issued_holder_bound_credential_confirming(&holder_key).await;
        let presentation = valid_presentation(&issued).await;

        assert_eq!(
            verify_sd_jwt_vc_presentation(presentation.as_bytes(), &jwks, &holder_bound_policy()),
            Ok(holder_bound_evidence()),
            "a proof over an accepted holder key was not verifiable"
        );

        // RFC 7638 excludes the algorithm, so the pinned thumbprint a relying
        // party holds is the same value either way.
        assert_eq!(
            crate::sdjwt_vc::holder_thumbprint(&holder_key).expect("the thumbprint computes"),
            crate::sdjwt_vc::holder_thumbprint(&holder_public_key())
                .expect("the thumbprint computes")
        );
    }

    /// An optional pre-established holder key is authenticated when the
    /// relying party pinned one, and a mismatch is a policy expectation rather
    /// than a possession failure.
    #[tokio::test]
    async fn a_pinned_holder_key_thumbprint_is_authenticated_when_supplied() {
        let (issued, jwks) = issued_holder_bound_credential().await;
        let presentation = valid_presentation(&issued).await;

        let mut document = holder_bound_policy_document();
        document.expected_holder_key_thumbprint = Some(
            crate::sdjwt_vc::holder_thumbprint(&holder_public_key())
                .expect("the holder thumbprint computes"),
        );
        let matching = document
            .clone()
            .try_into_policy(verification_instant())
            .expect("the fixture policy is usable");
        assert!(
            verify_sd_jwt_vc_presentation(presentation.as_bytes(), &jwks, &matching).is_ok(),
            "a matching pinned holder key is accepted"
        );

        document.expected_holder_key_thumbprint = Some(KEY_ID.to_owned());
        let mismatched = document
            .try_into_policy(verification_instant())
            .expect("the fixture policy is usable");
        assert_eq!(
            verify_sd_jwt_vc_presentation(presentation.as_bytes(), &jwks, &mismatched),
            Err(VerificationError::Policy)
        );
    }

    /// Every way a possession proof can fail reports the one key-binding
    /// class, so re-verification never reveals which check failed.
    #[tokio::test]
    async fn every_key_binding_failure_reports_the_one_key_binding_class() {
        let (issued, jwks) = issued_holder_bound_credential().await;
        let now = verification_instant().timestamp();
        let policy = holder_bound_policy();
        let valid = key_binding_claims(&issued, now);

        let body = |claims: &Value| serde_json::to_vec(claims).expect("claims serialize");
        let with = |member: &str, value: Value| {
            let mut claims = valid.clone();
            claims[member] = value;
            claims
        };

        let mut cases: Vec<(&str, String)> = Vec::new();

        // The issued credential itself, presented with no key-binding JWT at
        // all. Stripping the proof must never fall back to issuer-only
        // acceptance.
        cases.push(("an absent key-binding JWT", issued.clone()));

        // A proof addressed to some other verifier.
        cases.push((
            "a mismatched audience",
            present(
                &issued,
                &key_binding_header(),
                &body(&with("aud", json!("urn:example:other-relying-party"))),
                HOLDER_PRIVATE_JWK,
            )
            .await,
        ));

        // A proof answering some other challenge.
        cases.push((
            "a mismatched nonce",
            present(
                &issued,
                &key_binding_header(),
                &body(&with(
                    "nonce",
                    json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                )),
                HOLDER_PRIVATE_JWK,
            )
            .await,
        ));

        // A proof covering a different presentation prefix, which is how a
        // proof lifted from another presentation would arrive.
        cases.push((
            "a mismatched sd_hash",
            present(
                &issued,
                &key_binding_header(),
                &body(&with(
                    "sd_hash",
                    json!(URL_SAFE_NO_PAD.encode(presentation_disclosure_hash("other~"))),
                )),
                HOLDER_PRIVATE_JWK,
            )
            .await,
        ));

        // A proof older than the accepted window.
        cases.push((
            "a stale iat",
            present(
                &issued,
                &key_binding_header(),
                &body(&with("iat", json!(now - 3_600))),
                HOLDER_PRIVATE_JWK,
            )
            .await,
        ));

        // A proof signed by a key the credential never confirmed.
        cases.push((
            "a signer other than the confirmation key",
            present(&issued, &key_binding_header(), &body(&valid), PRIVATE_JWK).await,
        ));

        // An unsigned proof.
        cases.push((
            "an unsigned proof",
            format!(
                "{issued}{}.{}.",
                URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&json!({"alg": "none", "typ": "kb+jwt"}))
                        .expect("header serializes")
                ),
                URL_SAFE_NO_PAD.encode(body(&valid))
            ),
        ));

        // A header parameter outside the closed allowlist.
        cases.push((
            "a header parameter outside the allowlist",
            present(
                &issued,
                &json!({"alg": "ES256", "typ": "kb+jwt", "jwk": {"kty": "EC"}}),
                &body(&valid),
                HOLDER_PRIVATE_JWK,
            )
            .await,
        ));

        // A duplicate JSON member, which is refused rather than resolved to
        // one of the two values.
        let duplicated = format!(
            r#"{{"nonce":"{KEY_BINDING_NONCE}","aud":"{KEY_BINDING_AUDIENCE}","iat":{now},"sd_hash":"{}","iat":{now}}}"#,
            URL_SAFE_NO_PAD.encode(presentation_disclosure_hash(&issued))
        );
        cases.push((
            "a duplicate payload member",
            present(
                &issued,
                &key_binding_header(),
                duplicated.as_bytes(),
                HOLDER_PRIVATE_JWK,
            )
            .await,
        ));

        for (label, presentation) in &cases {
            assert_eq!(
                verify_sd_jwt_vc_presentation_report(presentation.as_bytes(), &jwks, &policy)
                    .err()
                    .map(|error| error.kind()),
                Some("key-binding"),
                "{label} must report the key-binding class"
            );
        }
    }

    /// The issuer signature over a presentation whose key binding fails is
    /// still valid. That must not be reported as an issuer-only success, and
    /// the failure must arrive before any policy comparison runs.
    #[tokio::test]
    async fn an_authentic_credential_with_a_failed_proof_is_rejected_not_downgraded() {
        let (issued, jwks) = issued_holder_bound_credential().await;
        let now = verification_instant().timestamp();
        let claims = key_binding_claims(&issued, now);
        let unproven = present(
            &issued,
            &key_binding_header(),
            &serde_json::to_vec(&claims).expect("claims serialize"),
            PRIVATE_JWK,
        )
        .await;

        // The same bytes minus the proof carry an issuer signature this
        // verifier accepts, so the rejection below is about possession alone.
        let parsed = split_sd_jwt(&issued, false).expect("the credential splits");
        assert!(verify_issuer_signed_credential(&parsed, &jwks, &[], false).is_ok());

        assert_eq!(
            verify_sd_jwt_vc_presentation_report(
                unproven.as_bytes(),
                &jwks,
                &holder_bound_policy()
            )
            .err(),
            Some(VerificationError::KeyBinding)
        );

        // A policy that could not match under any circumstances still reports
        // the key-binding class, so a failed proof reveals nothing about
        // whether the policy would have held.
        let mut document = holder_bound_policy_document();
        document.requirement = "urn:example:some-other-requirement".to_owned();
        let unmatchable = document
            .try_into_policy(verification_instant())
            .expect("the fixture policy is usable");
        assert_eq!(
            verify_sd_jwt_vc_presentation_report(unproven.as_bytes(), &jwks, &unmatchable).err(),
            Some(VerificationError::KeyBinding)
        );
    }

    /// A credential whose `cnf` the issuer never wrote cannot prove
    /// possession, so it is refused rather than verified without one.
    #[tokio::test]
    async fn a_holder_bound_credential_without_a_confirmation_cannot_be_presented() {
        let signer = fixture_signer().await;
        let input =
            crate::sdjwt_vc::issuance_input(&holder_bound_evidence(), None, &BTreeMap::new())
                .expect("evidence maps");
        let issued = signer
            .sign_sd_jwt_vc(input)
            .await
            .expect("SD-JWT VC serializes");
        let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        let presentation = valid_presentation(&issued).await;

        assert_eq!(
            verify_sd_jwt_vc_presentation(presentation.as_bytes(), &jwks, &holder_bound_policy()),
            Err(VerificationError::KeyBinding)
        );
    }

    /// Neither command accepts the other's document, and neither entry point
    /// accepts the other's serialization.
    #[tokio::test]
    async fn the_two_policy_documents_and_the_two_entry_points_stay_separate() {
        let audience_scoped_body =
            serde_json::to_vec(&policy_document_with_time_bounds(3_600, 0)).expect("serializes");
        serde_json::from_slice::<HolderBoundPresentationPolicyDocument>(&audience_scoped_body)
            .expect_err("the holder-bound document refuses a Version 1 body");

        let holder_bound_body =
            serde_json::to_vec(&holder_bound_policy_document()).expect("serializes");
        serde_json::from_slice::<EvidenceVerificationPolicyDocument>(&holder_bound_body)
            .expect_err("the Version 1 document refuses a holder-bound body");

        let (issued, jwks) = issued_holder_bound_credential().await;
        let presentation = valid_presentation(&issued).await;
        let (audience_scoped, audience_scoped_jwks, audience_scoped_policy) =
            issued_sd_jwt_vc().await;

        // `verify` refuses a presentation: it carries no trailing tilde.
        assert_eq!(
            verify_sd_jwt_vc(
                presentation.as_bytes(),
                &jwks,
                &policy_for(&fixture_evidence(), verification_instant())
            ),
            Err(VerificationError::MalformedJws)
        );

        // `verify-presentation` refuses an audience-scoped credential: it
        // carries the trailing tilde that marks an absent proof.
        assert_eq!(
            verify_sd_jwt_vc_presentation(
                audience_scoped.as_bytes(),
                &audience_scoped_jwks,
                &holder_bound_policy()
            ),
            Err(VerificationError::KeyBinding)
        );

        // The mode cross-check collapses to the one policy class in both
        // directions. An audience-scoped credential presented with a proof its
        // holder could not have made still reaches the mode comparison only
        // after possession fails, so the reverse direction is exercised on the
        // issued credential the Version 1 entry point does read.
        assert_eq!(
            verify_sd_jwt_vc(issued.as_bytes(), &jwks, &audience_scoped_policy),
            Err(VerificationError::Policy)
        );
    }

    /// The expected purpose is compared, and what it compares is provenance.
    ///
    /// The purpose is a signed statement of why the issuer released the
    /// assertion. Two mistakes are possible. The verifier could accept the
    /// pinned value without comparing it, which would let a credential issued
    /// for one reason satisfy a procedure that pinned another. Or the policy
    /// could grow a member a reader would take as permission to use a verified
    /// assertion for something, which would turn a provenance check into an
    /// authorization this product does not issue. Both are asserted here.
    #[tokio::test]
    async fn the_expected_issuance_purpose_is_compared_as_signed_provenance() {
        let (issued, jwks) = issued_holder_bound_credential().await;
        let presentation = valid_presentation(&issued).await;
        assert_eq!(
            verify_sd_jwt_vc_presentation(presentation.as_bytes(), &jwks, &holder_bound_policy()),
            Ok(holder_bound_evidence()),
            "the fixture presentation does not verify under its own policy"
        );

        let mut document = holder_bound_policy_document();
        document
            .expected_issuance_purpose
            .push_str("-under-another-authority");
        let repurposed = document
            .try_into_policy(verification_instant())
            .expect("the fixture policy states bounds the contract allows");
        assert_eq!(
            verify_sd_jwt_vc_presentation(presentation.as_bytes(), &jwks, &repurposed),
            Err(VerificationError::Policy),
            "the pinned issuance purpose was accepted without being compared"
        );

        // The document is closed, so this is the whole vocabulary a relying
        // party can state. Every member either pins something the issuer
        // signed or bounds the proof of possession. None of them grants,
        // licenses, or limits what the relying party may then do, and a member
        // that would read that way is refused rather than ignored.
        let body =
            serde_json::to_value(holder_bound_policy_document()).expect("the document serializes");
        assert_eq!(
            body.as_object()
                .expect("the document is an object")
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "apiVersion",
                "kind",
                "subjectBinding",
                "expectedAssuranceProfile",
                "issuedBy",
                "providedBy",
                "requirement",
                "evidenceType",
                "expectedIssuancePurpose",
                "configurationRevision",
                "expectedSubjects",
                "expectedOutputs",
                "revokedKeyIds",
                "maximumAssertionLifetimeSeconds",
                "keyBindingAudience",
                "keyBindingNonce",
                "maximumKeyBindingAgeSeconds",
                "clockSkewSeconds",
            ]),
            "the presentation policy vocabulary changed"
        );
        for authorization in ["permittedUse", "grantedPurpose", "retentionDays"] {
            let mut widened = body.clone();
            widened
                .as_object_mut()
                .expect("the document is an object")
                .insert(authorization.to_owned(), json!("case-assessment"));
            serde_json::from_value::<HolderBoundPresentationPolicyDocument>(widened)
                .expect_err("the closed policy document accepted a downstream-use authorization");
        }
    }
}

#[cfg(test)]
mod status_tests;
