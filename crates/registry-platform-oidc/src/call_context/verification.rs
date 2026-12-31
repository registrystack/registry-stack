// SPDX-License-Identifier: Apache-2.0
//! Shared typed verification of optional `Txn-Token` call contexts against
//! operator-pinned ES256 or ML-DSA-65 public keys and trust domain. Direct calls also
//! bind the accepted product audience and exact verified bearer token.
//!
//! [`CallContextVerifier`] verifies only the signed `Txn-Token` statement
//! itself. It never performs network fetches, never compares `sub` against an
//! access token's `sub`, and never grants access or widens authority. Routes
//! that require `Registry-Acting-For` header parity and an expected register
//! audience opt in via [`VerifiedCallContext::match_acting_for_header`], while
//! bare-header, service-stated acting-for, and no-context policy stay with
//! callers.

use std::collections::BTreeMap;
use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use registry_platform_audit::{
    AuditKeyHasher, CallContextActingFor, CallContextAudit, CallContextAuditError,
    CallContextPerson, CallContextRun, FunctionCallMeta, ServiceCallRoles,
};
use registry_platform_authcommon::FailedCheck;
use registry_platform_config::{CallContextVerifierConfig, SecretResolver};
use registry_platform_crypto::jws::{parse_compact_jws_for, JwsLimits};
use registry_platform_crypto::{constant_time_eq, parse_json_strict, PublicJwk, SigningAlgorithm};
use reqwest::header::HeaderMap;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::validation::{is_canonical_lowercase_uuid, DirectPageCalls};
use super::{
    ActingForContext, CallContextCallerKind, CallContextClaims, CallContextValidationError,
    CallVia, RunCorrelation, ScheduleContext, WebhookContext, ACTING_FOR_HEADER,
};
use crate::{public_jwks_document, StaticJwksError};

/// Request header carrying an optional signed `Txn-Token` call context.
pub const TXN_TOKEN_HEADER: &str = "txn-token";

/// JOSE `typ` header value required on signed `Txn-Token` call contexts.
pub const CALL_CONTEXT_TOKEN_TYPE: &str = "txntoken+jwt";

/// Full media type spelling refused by access-token verifiers alongside
/// [`CALL_CONTEXT_TOKEN_TYPE`].
const CALL_CONTEXT_MEDIA_TYPE: &str = "application/txntoken+jwt";

/// Machine-readable problem code returned with HTTP 400 when a `Txn-Token`
/// fails verification.
pub const CALL_CONTEXT_INVALID_CODE: &str = "call-context.invalid";

/// Maximum accepted `kid` byte length on a `Txn-Token` header or pinned key.
pub(super) const MAX_CALL_CONTEXT_KID_BYTES: usize = 1024;

/// Header parameters that could smuggle inline or remote key references.
const FORBIDDEN_HEADER_PARAMETERS: &[&str] = &["jku", "jwk", "x5u", "x5c"];

/// Algorithms a `Txn-Token` may be signed with. ES256 is the default;
/// ML-DSA-65 (RFC 9964) is the opt-in. Each pinned key fixes its own
/// algorithm, and a token's header `alg` must equal it.
pub(super) const CALL_CONTEXT_ALGORITHMS: [SigningAlgorithm; 2] =
    [SigningAlgorithm::Es256, SigningAlgorithm::MlDsa65];

/// Largest decoded protected header and payload of a `Txn-Token`.
const MAX_CALL_CONTEXT_HEADER_BYTES: usize = 4 * 1024;
const MAX_CALL_CONTEXT_PAYLOAD_BYTES: usize = 16 * 1024;

/// Largest signature the compact bound leaves room for: ML-DSA-87 (4,627
/// bytes, FIPS 204), so that moving to that set needs no new limit.
const MAX_CALL_CONTEXT_SIGNATURE_BYTES: usize = 4627;

const fn base64url_len(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

/// Strict size limits for compact `Txn-Token` JWS inputs. The compact bound
/// is the largest header, payload and signature in base64url plus the two
/// separators (33,486 bytes).
pub(super) const CALL_CONTEXT_JWS_LIMITS: JwsLimits = JwsLimits {
    max_compact_bytes: base64url_len(MAX_CALL_CONTEXT_HEADER_BYTES)
        + base64url_len(MAX_CALL_CONTEXT_PAYLOAD_BYTES)
        + base64url_len(MAX_CALL_CONTEXT_SIGNATURE_BYTES)
        + 2,
    max_header_bytes: MAX_CALL_CONTEXT_HEADER_BYTES,
    max_payload_bytes: MAX_CALL_CONTEXT_PAYLOAD_BYTES,
};

/// Returns `true` when `typ` names a `Txn-Token` call context in either short
/// or `application/` media-type form, matched ASCII case-insensitively.
#[must_use]
pub(crate) fn is_call_context_token_type(typ: &str) -> bool {
    typ.eq_ignore_ascii_case(CALL_CONTEXT_TOKEN_TYPE)
        || typ.eq_ignore_ascii_case(CALL_CONTEXT_MEDIA_TYPE)
}

/// Compute the canonical `ath` claim value (unpadded base64url SHA-256) for an
/// exact bearer token value.
#[must_use]
pub fn access_token_hash(bearer: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(bearer.as_bytes()))
}

pub(super) fn is_valid_kid(kid: &str) -> bool {
    !kid.trim().is_empty()
        && kid.len() <= MAX_CALL_CONTEXT_KID_BYTES
        && !kid.chars().any(char::is_control)
}

pub(super) fn is_valid_trust_domain(trust_domain: &str) -> bool {
    !trust_domain.is_empty()
        && trust_domain.trim() == trust_domain
        && !trust_domain.chars().any(char::is_control)
}

fn single_optional_header_str<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
    duplicate: CallContextVerificationError,
    malformed: CallContextVerificationError,
) -> Result<Option<&'a str>, CallContextVerificationError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(duplicate);
    }
    first.to_str().map(Some).map_err(|_| malformed)
}

fn parse_canonical_acting_for_header(
    headers: &HeaderMap,
) -> Result<Option<&str>, CallContextVerificationError> {
    let Some(raw) = single_optional_header_str(
        headers,
        ACTING_FOR_HEADER,
        CallContextVerificationError::DuplicateActingForHeader,
        CallContextVerificationError::MalformedActingForHeader,
    )?
    else {
        return Ok(None);
    };
    if is_canonical_lowercase_uuid(raw) {
        Ok(Some(raw))
    } else {
        Err(CallContextVerificationError::MalformedActingForHeader)
    }
}

fn validate_trust_domain(
    trust_domain: impl Into<String>,
) -> Result<String, CallContextVerifierConfigError> {
    let trust_domain = trust_domain.into();
    if !is_valid_trust_domain(&trust_domain) {
        return Err(CallContextVerifierConfigError::InvalidTrustDomain);
    }
    Ok(trust_domain)
}

/// Parse one pinned key: an ES256 key, or an RFC 9964 ML-DSA-65 key. The
/// key's own algorithm is the only one a token naming its `kid` may use.
fn parse_pinned_jwk_member(
    member: &Value,
    index: usize,
) -> Result<(String, PublicJwk), CallContextKeySetError> {
    let object = member
        .as_object()
        .ok_or(StaticJwksError::KeyNotAnObject { key: index })?;
    let kid = object
        .get("kid")
        .and_then(Value::as_str)
        .filter(|kid| !kid.is_empty())
        .ok_or(StaticJwksError::MissingKeyId { key: index })?;
    if !is_valid_kid(kid) {
        return Err(CallContextKeySetError::InvalidKeyId { key: index });
    }
    validate_jwk_use_metadata(object, index)?;
    let validated = if object.get("kty").and_then(Value::as_str) == Some("AKP") {
        parse_ml_dsa_65_jwk_member(member, object, index)?
    } else {
        parse_es256_jwk_member(member, object, index)?
    };
    Ok((kid.to_owned(), validated))
}

/// An RFC 9964 `AKP` key must state `alg: ML-DSA-65`; ML-DSA-44 and
/// ML-DSA-87 keys are refused.
fn parse_ml_dsa_65_jwk_member(
    member: &Value,
    object: &serde_json::Map<String, Value>,
    index: usize,
) -> Result<PublicJwk, CallContextKeySetError> {
    if object.get("alg").and_then(Value::as_str) != Some("ML-DSA-65") {
        return Err(CallContextKeySetError::UnsupportedKeyAlgorithm { key: index });
    }
    let serialized = serde_json::to_string(member)
        .map_err(|_| CallContextKeySetError::InvalidPublicKey { key: index })?;
    let validated = PublicJwk::parse(&serialized)
        .map_err(|_| CallContextKeySetError::InvalidPublicKey { key: index })?;
    if validated.algorithm().ok() != Some(SigningAlgorithm::MlDsa65) {
        return Err(CallContextKeySetError::UnsupportedKeyAlgorithm { key: index });
    }
    Ok(validated)
}

fn parse_es256_jwk_member(
    member: &Value,
    object: &serde_json::Map<String, Value>,
    index: usize,
) -> Result<PublicJwk, CallContextKeySetError> {
    let kty = object.get("kty").and_then(Value::as_str).unwrap_or("");
    let crv = object.get("crv").and_then(Value::as_str);
    let alg = match object.get("alg") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or(CallContextKeySetError::UnsupportedKeyAlgorithm { key: index })?,
        ),
    };
    if kty != "EC" || crv != Some("P-256") || alg.is_some_and(|alg| alg != "ES256") {
        return Err(CallContextKeySetError::UnsupportedKeyAlgorithm { key: index });
    }
    let serialized = serde_json::to_string(member)
        .map_err(|_| CallContextKeySetError::InvalidPublicKey { key: index })?;
    let validated = PublicJwk::parse(&serialized)
        .map_err(|_| CallContextKeySetError::InvalidPublicKey { key: index })?;
    if validated.algorithm().ok() != Some(SigningAlgorithm::Es256) {
        return Err(CallContextKeySetError::UnsupportedKeyAlgorithm { key: index });
    }
    Ok(validated)
}

fn validate_jwk_use_metadata(
    member: &serde_json::Map<String, Value>,
    index: usize,
) -> Result<(), CallContextKeySetError> {
    if let Some(key_use) = member.get("use") {
        if key_use.as_str() != Some("sig") {
            return Err(CallContextKeySetError::InvalidKeyUse { key: index });
        }
    }
    if let Some(key_ops) = member.get("key_ops") {
        let Some(ops) = key_ops.as_array() else {
            return Err(CallContextKeySetError::InvalidKeyUse { key: index });
        };
        if ops.is_empty() || !ops.iter().all(|value| value.as_str() == Some("verify")) {
            return Err(CallContextKeySetError::InvalidKeyUse { key: index });
        }
    }
    Ok(())
}

/// Configuration failure while loading a pinned [`CallContextKeySet`].
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[non_exhaustive]
pub enum CallContextKeySetError {
    /// The static JWKS document failed the shared public-JWKS rules.
    #[error(transparent)]
    StaticJwks(#[from] StaticJwksError),
    /// A key carries a blank, control-character, or oversized `kid`.
    #[error("key {key} has an invalid \"kid\"")]
    InvalidKeyId { key: usize },
    /// A key is neither an ES256 (`EC` / `P-256`) nor an ML-DSA-65 (`AKP`)
    /// verification key.
    #[error("key {key} is not an ES256 (EC/P-256) or ML-DSA-65 (AKP) public verification key")]
    UnsupportedKeyAlgorithm { key: usize },
    /// A key declares a `use` or `key_ops` value incompatible with signature verification.
    #[error("key {key} is not usable for signature verification")]
    InvalidKeyUse { key: usize },
    /// A key failed EC/P-256 or ML-DSA-65 public-key validation.
    #[error("key {key} is not a valid ES256 or ML-DSA-65 public key")]
    InvalidPublicKey { key: usize },
}

/// Configuration failure while constructing a [`CallContextVerifier`].
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[non_exhaustive]
pub enum CallContextVerifierConfigError {
    /// The configured trust domain is blank, padded with whitespace, or
    /// contains control characters.
    #[error("call context trust domain must be a non-blank string without surrounding whitespace or control characters")]
    InvalidTrustDomain,
    /// The resolver could not read the configured public JWKS document.
    #[error("cannot load the call context public key set. Check the file and permissions for jwksSource.documentRef")]
    DocumentUnavailable,
    /// The pinned public key set could not be loaded.
    #[error(transparent)]
    KeySet(#[from] CallContextKeySetError),
}

/// Verification failure for a presented `Txn-Token` call context or its
/// optional header or mandate request checks.
///
/// Every variant maps to HTTP 400 with problem code `call-context.invalid`.
/// Display text, `Debug`, and [`Self::reason`] carry only fixed check and
/// claim names, never token bytes, header values, subjects, bearer tokens, or
/// key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Error)]
#[non_exhaustive]
pub enum CallContextVerificationError {
    /// More than one `Txn-Token` header was presented.
    #[error("multiple Txn-Token headers are not allowed")]
    DuplicateHeader,
    /// The `Txn-Token` header value or compact JWS framing/header is malformed or oversized.
    #[error("call context token is malformed")]
    MalformedToken,
    /// The protected header carries a forbidden key-injection parameter.
    #[error("call context token header carries a forbidden parameter")]
    ForbiddenHeaderParameter,
    /// The protected header `typ` is missing or not `txntoken+jwt`.
    #[error("call context token type must be txntoken+jwt")]
    InvalidTokenType,
    /// The protected header `alg` is missing, is neither `ES256` nor
    /// `ML-DSA-65`, or is not the algorithm of the pinned key its `kid` names.
    #[error("call context token algorithm must be ES256 or ML-DSA-65 and match its key")]
    AlgorithmNotAllowed,
    /// The protected header `kid` is missing, blank, malformed, or oversized.
    #[error("call context token is missing a valid kid")]
    MissingKeyId,
    /// No pinned public key matches the token's `kid`.
    #[error("call context token kid is unknown")]
    UnknownKeyId,
    /// Cryptographic signature verification failed.
    #[error("call context token signature is invalid")]
    SignatureInvalid,
    /// The verified payload is not strict JSON or cannot decode into `CallContextClaims`.
    #[error("call context token claims are malformed")]
    MalformedClaims,
    /// The decoded claims failed structural, lifetime, or fixed-leeway clock validation.
    #[error(transparent)]
    InvalidClaims(#[from] CallContextValidationError),
    /// The `aud` claim does not equal the configured trust domain.
    #[error("call context trust domain does not match")]
    TrustDomainMismatch,
    /// The `tctx.audience` claim does not equal the accepted bearer audience.
    #[error("call context target audience does not match")]
    TargetAudienceMismatch,
    /// The `ath` claim does not match the SHA-256 hash of the verified bearer token.
    #[error("call context bearer token hash does not match")]
    AccessTokenHashMismatch,
    /// More than one `Registry-Acting-For` header was presented.
    #[error("multiple Registry-Acting-For headers are not allowed")]
    DuplicateActingForHeader,
    /// The `Registry-Acting-For` header is not valid UTF-8 or not a canonical lowercase UUID.
    #[error("Registry-Acting-For header must be a canonical lowercase UUID")]
    MalformedActingForHeader,
    /// A `Registry-Acting-For` header was presented while `tctx.actingFor` is absent.
    #[error("Registry-Acting-For header requires tctx.actingFor in call context")]
    UnexpectedActingForHeader,
    /// `tctx.actingFor` is present while `Registry-Acting-For` is absent.
    #[error("call context tctx.actingFor requires a matching Registry-Acting-For header")]
    MissingActingForHeader,
    /// `tctx.actingFor.register` does not equal the route's expected BReg audience.
    #[error("call context acting-for register does not match expected register")]
    ActingForRegisterMismatch,
    /// The header or mandate request party does not equal `tctx.actingFor.party`.
    #[error("Registry-Acting-For header does not match call context party")]
    ActingForPartyMismatch,
    /// The forwarded context states a service caller.
    #[error("forwarded call context requires a person")]
    ForwardedCallerNotPerson,
    /// The forwarded context lacks a party selection.
    #[error("forwarded call context requires tctx.actingFor")]
    ForwardedPartyMissing,
    /// The mandate request actor differs from the signed subject or sign-in issuer.
    #[error("forwarded call context does not match mandate request actor")]
    ForwardedActorMismatch,
}

impl CallContextVerificationError {
    /// Machine-readable problem code (`call-context.invalid`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        CALL_CONTEXT_INVALID_CODE
    }

    /// HTTP status code (`400 Bad Request`).
    #[must_use]
    pub const fn http_status(self) -> u16 {
        400
    }

    /// Stable, value-free failed-check label for operator logs.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::DuplicateHeader => "duplicate-header",
            Self::MalformedToken => "malformed-token",
            Self::ForbiddenHeaderParameter => "forbidden-header-parameter",
            Self::InvalidTokenType => "invalid-token-type",
            Self::AlgorithmNotAllowed => "algorithm-not-allowed",
            Self::MissingKeyId => "missing-kid",
            Self::UnknownKeyId => "unknown-kid",
            Self::SignatureInvalid => "signature-invalid",
            Self::MalformedClaims => "malformed-claims",
            Self::InvalidClaims(error) => error.reason(),
            Self::TrustDomainMismatch => "trust-domain-mismatch",
            Self::TargetAudienceMismatch => "target-audience-mismatch",
            Self::AccessTokenHashMismatch => "ath-mismatch",
            Self::DuplicateActingForHeader => "duplicate-acting-for-header",
            Self::MalformedActingForHeader => "malformed-acting-for-header",
            Self::UnexpectedActingForHeader => "unexpected-acting-for-header",
            Self::MissingActingForHeader => "missing-acting-for-header",
            Self::ActingForRegisterMismatch => "acting-for-register-mismatch",
            Self::ActingForPartyMismatch => "acting-for-party-mismatch",
            Self::ForwardedCallerNotPerson => "forwarded-caller-not-person",
            Self::ForwardedPartyMissing => "forwarded-party-missing",
            Self::ForwardedActorMismatch => "forwarded-actor-mismatch",
        }
    }

    /// Shared admission/credential check category for refusal metrics and logs.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub const fn failed_check(self) -> FailedCheck {
        match self {
            Self::DuplicateHeader
            | Self::MalformedToken
            | Self::ForbiddenHeaderParameter
            | Self::DuplicateActingForHeader
            | Self::MalformedActingForHeader => FailedCheck::CredentialMalformed,
            Self::InvalidTokenType => FailedCheck::TokenType,
            Self::AlgorithmNotAllowed => FailedCheck::TokenAlgorithm,
            Self::MissingKeyId | Self::UnknownKeyId => FailedCheck::TokenKey,
            Self::SignatureInvalid => FailedCheck::TokenSignature,
            Self::TrustDomainMismatch
            | Self::TargetAudienceMismatch
            | Self::ActingForRegisterMismatch => FailedCheck::TokenAudience,
            Self::MalformedClaims
            | Self::AccessTokenHashMismatch
            | Self::UnexpectedActingForHeader
            | Self::MissingActingForHeader
            | Self::ActingForPartyMismatch
            | Self::ForwardedCallerNotPerson
            | Self::ForwardedPartyMissing
            | Self::ForwardedActorMismatch => FailedCheck::TokenClaims,
            Self::InvalidClaims(error) => match error {
                CallContextValidationError::Expired
                | CallContextValidationError::IssuedInFuture
                | CallContextValidationError::NotYetValid
                | CallContextValidationError::NonPositiveLifetime
                | CallContextValidationError::LifetimeExceedsMaximum => FailedCheck::TokenTime,
                CallContextValidationError::InvalidClaimValue(_)
                | CallContextValidationError::DisallowedCallerKindViaPair
                | CallContextValidationError::PartialFunctionClaims
                | CallContextValidationError::MissingFunctionClaims
                | CallContextValidationError::MissingRequiredClaim(_)
                | CallContextValidationError::DisallowedClaim(_)
                | CallContextValidationError::ActingForRequiresPerson
                | CallContextValidationError::QueuedWebhookMissingRun
                | CallContextValidationError::InlineWebhookDisallowsRun => FailedCheck::TokenClaims,
            },
        }
    }
}

/// Pinned ES256 and ML-DSA-65 public key set for verifying `Txn-Token` call
/// contexts.
#[derive(Clone)]
pub struct CallContextKeySet {
    keys: BTreeMap<String, PublicJwk>,
}

impl fmt::Debug for CallContextKeySet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallContextKeySet")
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl CallContextKeySet {
    /// Parse and validate an operator-pinned static JWKS document containing
    /// one or more ES256 (`EC` / `P-256`) or ML-DSA-65 (RFC 9964 `AKP`) public
    /// verification keys. The caller bounds the size of `bytes`.
    pub fn from_jwks_bytes(bytes: &[u8]) -> Result<Self, CallContextKeySetError> {
        let document = public_jwks_document(bytes)?;
        let raw_keys = document
            .get("keys")
            .and_then(Value::as_array)
            .ok_or(StaticJwksError::NotAKeySet)?;
        let mut keys = BTreeMap::new();
        for (index, member) in raw_keys.iter().enumerate() {
            let (kid, public_jwk) = parse_pinned_jwk_member(member, index)?;
            if keys.insert(kid, public_jwk).is_some() {
                return Err(StaticJwksError::RepeatedKeyId { key: index }.into());
            }
        }
        Ok(Self { keys })
    }

    /// Number of pinned verification keys currently loaded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns `true` when no keys are loaded (always `false` for constructed sets).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Iterate over the pinned key identifiers in deterministic order.
    pub fn key_ids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }

    fn get(&self, kid: &str) -> Option<&PublicJwk> {
        self.keys.get(kid)
    }
}

/// Shared offline verifier for optional `Txn-Token` call contexts.
#[derive(Clone)]
pub struct CallContextVerifier {
    trust_domain: String,
    key_set: CallContextKeySet,
    direct_page_calls: DirectPageCalls,
}

impl fmt::Debug for CallContextVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallContextVerifier")
            .field("trust_domain", &self.trust_domain)
            .field("key_count", &self.key_set.len())
            .field("direct_page_calls", &self.direct_page_calls)
            .finish()
    }
}

impl CallContextVerifier {
    /// Construct a verifier pinned to `trust_domain` and `key_set`.
    pub fn new(
        trust_domain: impl Into<String>,
        key_set: CallContextKeySet,
    ) -> Result<Self, CallContextVerifierConfigError> {
        Ok(Self {
            trust_domain: validate_trust_domain(trust_domain)?,
            key_set,
            direct_page_calls: DirectPageCalls::default(),
        })
    }

    /// Load the static public JWKS from `authentication.callContext` once.
    /// Rebuild the verifier to pick up a rotated key set.
    pub fn from_config(
        config: &CallContextVerifierConfig,
        secrets: &SecretResolver,
    ) -> Result<Self, CallContextVerifierConfigError> {
        let document = secrets
            .resolve_public_document_reference(config.document_ref())
            .map_err(|_| CallContextVerifierConfigError::DocumentUnavailable)?;
        Self::from_jwks_bytes(config.trust_domain.as_str(), document.expose_secret())
    }

    /// Construct a verifier directly from `trust_domain` and static JWKS JSON bytes.
    pub fn from_jwks_bytes(
        trust_domain: impl Into<String>,
        jwks_bytes: &[u8],
    ) -> Result<Self, CallContextVerifierConfigError> {
        let trust_domain = validate_trust_domain(trust_domain)?;
        let key_set = CallContextKeySet::from_jwks_bytes(jwks_bytes)?;
        Ok(Self {
            trust_domain,
            key_set,
            direct_page_calls: DirectPageCalls::default(),
        })
    }

    /// Also accept a direct page call of a person who has chosen no party.
    /// Session signs that shape for Registry Documents alone, so every other
    /// verifier keeps refusing it.
    #[must_use]
    pub fn accept_direct_page_without_party(mut self) -> Self {
        self.direct_page_calls = DirectPageCalls::WithOrWithoutParty;
        self
    }

    /// Accept direct page calls with roles bound to the audience and bearer.
    /// Session signs this shape for Flow, including an empty set of roles
    /// when the person holds none.
    #[must_use]
    pub fn accept_direct_page_with_roles(mut self) -> Self {
        self.direct_page_calls = DirectPageCalls::FlowRoles;
        self
    }

    /// The configured trust domain (`aud`).
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// The pinned public key set.
    #[must_use]
    pub const fn key_set(&self) -> &CallContextKeySet {
        &self.key_set
    }

    /// Verify an optional `Txn-Token` header against the current wall clock.
    pub fn verify_optional_header(
        &self,
        headers: &HeaderMap,
        accepted_audience: &str,
        bearer: &str,
    ) -> Result<Option<VerifiedCallContext>, CallContextVerificationError> {
        self.verify_optional_header_at(headers, accepted_audience, bearer, Utc::now().timestamp())
    }

    /// Verify an optional `Txn-Token` header against an explicit `now` Unix
    /// timestamp in seconds.
    pub fn verify_optional_header_at(
        &self,
        headers: &HeaderMap,
        accepted_audience: &str,
        bearer: &str,
        now: i64,
    ) -> Result<Option<VerifiedCallContext>, CallContextVerificationError> {
        let Some(raw) = single_optional_header_str(
            headers,
            TXN_TOKEN_HEADER,
            CallContextVerificationError::DuplicateHeader,
            CallContextVerificationError::MalformedToken,
        )?
        else {
            return Ok(None);
        };
        self.verify_token_at(raw, accepted_audience, bearer, now)
            .map(Some)
    }

    /// Verify a presented `Txn-Token` string against the current wall clock.
    pub fn verify_token(
        &self,
        token: &str,
        accepted_audience: &str,
        bearer: &str,
    ) -> Result<VerifiedCallContext, CallContextVerificationError> {
        self.verify_token_at(token, accepted_audience, bearer, Utc::now().timestamp())
    }

    /// Verify a presented `Txn-Token` string against an explicit `now` Unix
    /// timestamp in seconds.
    pub fn verify_token_at(
        &self,
        token: &str,
        accepted_audience: &str,
        bearer: &str,
        now: i64,
    ) -> Result<VerifiedCallContext, CallContextVerificationError> {
        let claims = self.verify_signed_claims_at(token, now)?;
        if claims.tctx.audience != accepted_audience {
            return Err(CallContextVerificationError::TargetAudienceMismatch);
        }
        if bearer.is_empty() || bearer.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return Err(CallContextVerificationError::AccessTokenHashMismatch);
        }
        let expected_ath = access_token_hash(bearer);
        if !constant_time_eq(claims.ath.as_bytes(), expected_ath.as_bytes()) {
            return Err(CallContextVerificationError::AccessTokenHashMismatch);
        }

        VerifiedCallContext::from_validated_claims(claims, self.direct_page_calls)
    }

    /// Verify a forwarded statement at Unix time `now` in seconds. Only the
    /// original recipient can bind `ath` and `tctx.audience` to its bearer.
    /// Authenticate and authorize the forwarding service independently and
    /// call [`ForwardedCallContext::match_mandate_request`] before lookup.
    pub fn verify_forwarded_token_at(
        &self,
        token: &str,
        now: i64,
    ) -> Result<ForwardedCallContext, CallContextVerificationError> {
        self.verify_signed_claims_at(token, now)
            .map(ForwardedCallContext)
    }

    fn verify_signed_claims_at(
        &self,
        token: &str,
        now: i64,
    ) -> Result<CallContextClaims, CallContextVerificationError> {
        if token.is_empty() || token.bytes().any(|byte| byte.is_ascii_whitespace()) {
            return Err(CallContextVerificationError::MalformedToken);
        }
        let jws = parse_compact_jws_for(token, &CALL_CONTEXT_JWS_LIMITS, &CALL_CONTEXT_ALGORITHMS)
            .map_err(|_| CallContextVerificationError::MalformedToken)?;
        let header = jws.header();
        if FORBIDDEN_HEADER_PARAMETERS
            .iter()
            .any(|parameter| header.contains_key(*parameter))
        {
            return Err(CallContextVerificationError::ForbiddenHeaderParameter);
        }
        if header.get("typ").and_then(Value::as_str) != Some(CALL_CONTEXT_TOKEN_TYPE) {
            return Err(CallContextVerificationError::InvalidTokenType);
        }
        let algorithm = jws
            .algorithm()
            .ok()
            .filter(|algorithm| CALL_CONTEXT_ALGORITHMS.contains(algorithm))
            .ok_or(CallContextVerificationError::AlgorithmNotAllowed)?;
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .filter(|kid| is_valid_kid(kid))
            .ok_or(CallContextVerificationError::MissingKeyId)?;
        let public_key = self
            .key_set
            .get(kid)
            .ok_or(CallContextVerificationError::UnknownKeyId)?;
        // No fallback between algorithms: the header must name the algorithm
        // of the key its kid resolves to.
        if public_key.algorithm().ok() != Some(algorithm) {
            return Err(CallContextVerificationError::AlgorithmNotAllowed);
        }

        let payload_bytes = jws
            .verify(public_key, &[algorithm])
            .map_err(|_| CallContextVerificationError::SignatureInvalid)?;
        let payload_value = parse_json_strict(payload_bytes)
            .map_err(|_| CallContextVerificationError::MalformedClaims)?;
        if !payload_value.is_object() {
            return Err(CallContextVerificationError::MalformedClaims);
        }
        let claims: CallContextClaims = serde_json::from_value(payload_value)
            .map_err(|_| CallContextVerificationError::MalformedClaims)?;

        claims.validate_at_with(now, self.direct_page_calls)?;

        if claims.aud != self.trust_domain {
            return Err(CallContextVerificationError::TrustDomainMismatch);
        }
        Ok(claims)
    }
}

/// Signed evidence for a mandate request, without a bearer binding.
pub struct ForwardedCallContext(CallContextClaims);

impl fmt::Debug for ForwardedCallContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ForwardedCallContext")
            .finish_non_exhaustive()
    }
}

impl ForwardedCallContext {
    /// Signed call identifier for the register's audit.
    #[must_use]
    pub fn call_id(&self) -> &str {
        &self.0.txn
    }

    /// Sign-in kind, present for every person matched by [`Self::match_mandate_request`].
    #[must_use]
    pub fn sign_in(&self) -> Option<&str> {
        self.0.rctx.sign_in.as_deref()
    }

    /// Function identifier and declaration digest, absent for direct page calls.
    #[must_use]
    pub fn function(&self) -> Option<(&str, &str)> {
        self.0
            .scope
            .as_deref()
            .zip(self.0.tctx.declaration_digest.as_deref())
    }

    /// Match the signed person and party selection to the register's own
    /// audience and the exact actor and party in the mandate request.
    pub fn match_mandate_request(
        &self,
        expected_register: &str,
        actor_issuer: &str,
        actor_subject: &str,
        party: &str,
    ) -> Result<(), CallContextVerificationError> {
        let claims = &self.0;
        if claims.rctx.caller_kind != CallContextCallerKind::Person {
            return Err(CallContextVerificationError::ForwardedCallerNotPerson);
        }
        let acting_for = claims
            .tctx
            .acting_for
            .as_ref()
            .ok_or(CallContextVerificationError::ForwardedPartyMissing)?;
        acting_for.match_register_and_party(expected_register, party)?;
        if !constant_time_eq(claims.sub.as_bytes(), actor_subject.as_bytes())
            || claims.rctx.sign_in_issuer.as_deref() != Some(actor_issuer)
        {
            return Err(CallContextVerificationError::ForwardedActorMismatch);
        }
        Ok(())
    }
}

impl ActingForContext {
    fn match_register_and_party(
        &self,
        expected_register: &str,
        party: &str,
    ) -> Result<(), CallContextVerificationError> {
        if expected_register.trim().is_empty() || self.register != expected_register {
            return Err(CallContextVerificationError::ActingForRegisterMismatch);
        }
        if !constant_time_eq(party.as_bytes(), self.party.as_bytes()) {
            return Err(CallContextVerificationError::ActingForPartyMismatch);
        }
        Ok(())
    }
}

/// Verified `Txn-Token` call context.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct VerifiedCallContext {
    pub call_id: String,
    /// Identifier of this one context (`jti`), when the signer wrote it.
    pub context_id: Option<String>,
    pub trust_domain: String,
    pub audience: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub subject: VerifiedCallContextSubject,
    pub function: Option<VerifiedFunctionCall>,
    pub service_role: Option<String>,
    pub acting_for: Option<ActingForContext>,
    direct_page_calls: DirectPageCalls,
}

impl VerifiedCallContext {
    fn from_validated_claims(
        claims: CallContextClaims,
        direct_page_calls: DirectPageCalls,
    ) -> Result<Self, CallContextVerificationError> {
        let function = match (claims.scope, claims.req_wl, claims.tctx.declaration_digest) {
            (Some(function), Some(service), Some(declaration_digest)) => {
                Some(VerifiedFunctionCall {
                    function,
                    service,
                    declaration_digest,
                })
            }
            (None, None, None) => None,
            _ => {
                return Err(CallContextVerificationError::InvalidClaims(
                    CallContextValidationError::PartialFunctionClaims,
                ))
            }
        };

        let subject = match claims.rctx.caller_kind {
            CallContextCallerKind::Person => {
                let sign_in =
                    claims
                        .rctx
                        .sign_in
                        .ok_or(CallContextVerificationError::InvalidClaims(
                            CallContextValidationError::MissingRequiredClaim("rctx.signIn"),
                        ))?;
                let sign_in_issuer = claims.rctx.sign_in_issuer.ok_or(
                    CallContextVerificationError::InvalidClaims(
                        CallContextValidationError::MissingRequiredClaim("rctx.signInIssuer"),
                    ),
                )?;
                VerifiedCallContextSubject::Person(VerifiedPersonSubject {
                    sign_in_issuer,
                    subject: claims.sub,
                    sign_in,
                    sign_in_external: claims.rctx.sign_in_external,
                    product_issuer: claims.rctx.product_issuer,
                    person_roles: claims.rctx.person_roles,
                })
            }
            CallContextCallerKind::Service => {
                VerifiedCallContextSubject::Service(VerifiedServiceSubject {
                    client: claims.sub,
                    via: claims.rctx.via,
                    caller_role: claims.rctx.caller_role,
                    run: claims.tctx.run,
                    schedule: claims.tctx.schedule,
                    webhook: claims.tctx.webhook,
                })
            }
        };

        Ok(Self {
            call_id: claims.txn,
            context_id: claims.jti,
            trust_domain: claims.aud,
            audience: claims.tctx.audience,
            issued_at: claims.iat,
            expires_at: claims.exp,
            subject,
            function,
            service_role: claims.tctx.service_role,
            acting_for: claims.tctx.acting_for,
            direct_page_calls,
        })
    }

    /// Caller kind derived from [`Self::subject`].
    #[must_use]
    pub const fn caller_kind(&self) -> CallContextCallerKind {
        match &self.subject {
            VerifiedCallContextSubject::Person(_) => CallContextCallerKind::Person,
            VerifiedCallContextSubject::Service(_) => CallContextCallerKind::Service,
        }
    }

    /// Handler entry kind (`rctx.via`).
    #[must_use]
    pub const fn via(&self) -> CallVia {
        match &self.subject {
            VerifiedCallContextSubject::Person(_) => CallVia::Page,
            VerifiedCallContextSubject::Service(service) => service.via,
        }
    }

    /// Verified person subject when `caller_kind` is `person`.
    #[must_use]
    pub const fn person(&self) -> Option<&VerifiedPersonSubject> {
        match &self.subject {
            VerifiedCallContextSubject::Person(person) => Some(person),
            VerifiedCallContextSubject::Service(_) => None,
        }
    }

    /// Verified service subject when `caller_kind` is `service`.
    #[must_use]
    pub const fn service(&self) -> Option<&VerifiedServiceSubject> {
        match &self.subject {
            VerifiedCallContextSubject::Person(_) => None,
            VerifiedCallContextSubject::Service(service) => Some(service),
        }
    }

    /// Build the shared audit record for this verified call. Without a keyed
    /// hasher, the record omits identity references and the acting-for register.
    /// Products enforce their own key requirements and choose the audit entry.
    pub fn to_audit(
        &self,
        hasher: Option<&AuditKeyHasher>,
    ) -> Result<CallContextAudit, CallContextAuditError> {
        let call = self.function.as_ref().map(|function| FunctionCallMeta {
            call_id: &self.call_id,
            function: &function.function,
            declaration_digest: &function.declaration_digest,
        });
        let service_role = self.service_role.as_deref();
        match &self.subject {
            VerifiedCallContextSubject::Person(person) => {
                let person = CallContextPerson {
                    sign_in_issuer: &person.sign_in_issuer,
                    subject: &person.subject,
                    sign_in: &person.sign_in,
                };
                let party = self
                    .acting_for
                    .as_ref()
                    .map(|acting_for| CallContextActingFor {
                        register: &acting_for.register,
                        party: &acting_for.party,
                    });
                match (call, party) {
                    (Some(call), party) => {
                        CallContextAudit::person_function(hasher, call, person, party, service_role)
                    }
                    (None, Some(party)) => {
                        CallContextAudit::direct_page(hasher, &self.call_id, person, party)
                    }
                    (None, None) => match self.direct_page_calls {
                        DirectPageCalls::WithParty => {
                            Err(CallContextAuditError::InvalidField("actingFor"))
                        }
                        DirectPageCalls::WithOrWithoutParty | DirectPageCalls::FlowRoles => {
                            CallContextAudit::direct_page_without_party(
                                hasher,
                                &self.call_id,
                                person,
                            )
                        }
                    },
                }
            }
            VerifiedCallContextSubject::Service(service) => {
                let call = call.ok_or(CallContextAuditError::InvalidField("function"))?;
                let client = &service.client;
                let roles = ServiceCallRoles {
                    caller_role: service.caller_role.as_deref(),
                    service_role,
                };
                let run = service.run.as_ref().map(|run| CallContextRun {
                    id: &run.id,
                    step: &run.step,
                    attempt: run.attempt,
                });
                match (service.via, run, &service.webhook) {
                    (CallVia::Machine, None, None) => {
                        CallContextAudit::machine(hasher, call, client, roles)
                    }
                    (CallVia::Schedule, Some(run), None) => {
                        CallContextAudit::schedule(hasher, call, client, run, roles)
                    }
                    (CallVia::Webhook, Some(run), Some(hook)) => CallContextAudit::queued_webhook(
                        hasher,
                        call,
                        client,
                        run,
                        &hook.event_id,
                        roles,
                    ),
                    (CallVia::Webhook, None, Some(hook)) => CallContextAudit::inline_webhook(
                        hasher,
                        call,
                        client,
                        &hook.event_id,
                        service_role,
                    ),
                    _ => Err(CallContextAuditError::InvalidField("via")),
                }
            }
        }
    }

    /// Check `Registry-Acting-For` header parity and the expected register
    /// against this already-verified call context.
    ///
    /// Routes opt in to this check after verifying `Txn-Token` when they
    /// require header/context parity for an expected BReg register audience:
    /// - Both `Registry-Acting-For` and `tctx.actingFor` absent returns
    ///   `Ok(None)`.
    /// - Exactly one canonical lowercase UUID `Registry-Acting-For` header
    ///   equal to `tctx.actingFor.party`, with `tctx.actingFor.register` equal
    ///   to `expected_register`, returns `Ok(Some(acting_for))`.
    /// - Any repeated or malformed header, one-sided presence, register
    ///   mismatch, or party mismatch returns `400 call-context.invalid` with a
    ///   value-free named check.
    ///
    /// Never equates `self.audience` to `expected_register`, never inspects
    /// `Registry-Acting-For-Actor`, and leaves bare-header or no-context
    /// policy to the calling route.
    pub fn match_acting_for_header(
        &self,
        headers: &HeaderMap,
        expected_register: &str,
    ) -> Result<Option<&ActingForContext>, CallContextVerificationError> {
        let header_party = parse_canonical_acting_for_header(headers)?;
        match (header_party, self.acting_for.as_ref()) {
            (None, None) => Ok(None),
            (Some(_), None) => Err(CallContextVerificationError::UnexpectedActingForHeader),
            (None, Some(_)) => Err(CallContextVerificationError::MissingActingForHeader),
            (Some(header_party), Some(acting_for)) => {
                acting_for.match_register_and_party(expected_register, header_party)?;
                Ok(Some(acting_for))
            }
        }
    }
}

impl fmt::Debug for VerifiedCallContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedCallContext")
            .field("call_id", &self.call_id)
            .field("context_id", &self.context_id)
            .field("trust_domain", &self.trust_domain)
            .field("audience", &self.audience)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("subject", &self.subject)
            .field("function", &self.function)
            .field("service_role", &self.service_role)
            .field("acting_for", &self.acting_for)
            .finish()
    }
}

/// Typed verified caller subject.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifiedCallContextSubject {
    Person(VerifiedPersonSubject),
    Service(VerifiedServiceSubject),
}

/// Verified person subject (`rctx.callerKind == person`, `rctx.via == page`).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct VerifiedPersonSubject {
    pub sign_in_issuer: String,
    pub subject: String,
    pub sign_in: String,
    /// True when `sign_in_issuer` and `subject` are those of an external
    /// identity provider. `None` when the signer did not say.
    pub sign_in_external: Option<bool>,
    /// Issuer of this person's product tokens, whose subject is `subject`.
    /// `None` when the signer did not say. Never take `sign_in_issuer`
    /// instead: another person can have the same subject there.
    pub product_issuer: Option<String>,
    /// Sorted, distinct role names signed for this audience. A missing proof
    /// is different from a signed empty list.
    pub person_roles: Option<Vec<String>>,
}

impl fmt::Debug for VerifiedPersonSubject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedPersonSubject")
            .field("sign_in_issuer", &"<redacted>")
            .field("subject", &"<redacted>")
            .field("sign_in", &self.sign_in)
            .field("sign_in_external", &self.sign_in_external)
            .field(
                "product_issuer",
                &self.product_issuer.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Verified service subject (`rctx.callerKind == service`).
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct VerifiedServiceSubject {
    pub client: String,
    pub via: CallVia,
    pub caller_role: Option<String>,
    pub run: Option<RunCorrelation>,
    pub schedule: Option<ScheduleContext>,
    pub webhook: Option<WebhookContext>,
}

impl fmt::Debug for VerifiedServiceSubject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedServiceSubject")
            .field("client", &"<redacted>")
            .field("via", &self.via)
            .field("caller_role", &self.caller_role)
            .field("run", &self.run)
            .field("schedule", &self.schedule)
            .field("webhook", &self.webhook)
            .finish()
    }
}

/// Verified function-call metadata (`scope`, `req_wl`, `tctx.declarationDigest`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct VerifiedFunctionCall {
    pub function: String,
    pub service: String,
    pub declaration_digest: String,
}

#[cfg(test)]
pub(super) mod tests;
