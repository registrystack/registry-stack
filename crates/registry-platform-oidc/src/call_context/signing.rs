// SPDX-License-Identifier: Apache-2.0
//! Shared typed signer for `Txn-Token` call contexts.
//!
//! [`CallContextSigner`] constructs and signs only typed [`CallContextClaims`]
//! values for the approved call shapes, binding `aud` to the configured trust
//! domain, `ath` to the SHA-256 hash of the accompanying bearer token, and the
//! protected header to the key's algorithm (`ES256` by default, or the
//! `ML-DSA-65` opt-in), `typ: txntoken+jwt`, and the validated `kid`. It never emits `iss` or `nbf`, never parses or validates bearer token
//! authority, and leaves Session selection, pass deadlines, configuration, and
//! key custody to callers.

use std::fmt;
use std::sync::Arc;

use chrono::Utc;
use registry_platform_crypto::jws::sign_compact_jws;
use registry_platform_crypto::{
    KeyReadiness, LocalJwkSigner, PrivateJwk, PublicJwk, SigningAlgorithm, SigningProvider,
};
use serde_json::{Map, Value};
use thiserror::Error;

use super::validation::DirectPageCalls;
use super::verification::{
    is_valid_kid, is_valid_trust_domain, CALL_CONTEXT_ALGORITHMS, CALL_CONTEXT_JWS_LIMITS,
};
use super::{
    access_token_hash, validate_lifetime, ActingForContext, CallContextCallerKind,
    CallContextClaims, CallContextValidationError, CallVia, RequesterContext, RunCorrelation,
    ScheduleContext, TransactionContext, WebhookContext, WebhookDelivery, CALL_CONTEXT_TOKEN_TYPE,
};

/// Configuration failure while constructing a [`CallContextSigner`].
///
/// Every variant and formatted message is value-free so operator logs never
/// expose private key material, key coordinates, or secret references.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Error)]
#[non_exhaustive]
pub enum CallContextSignerConfigError {
    /// The configured trust domain is blank, padded with whitespace, or
    /// contains control characters.
    #[error(
        "call context trust domain must be a non-blank string without surrounding whitespace or control characters"
    )]
    InvalidTrustDomain,
    /// The signing key or provider uses neither ES256 (`EC` / `P-256`) nor
    /// ML-DSA-65 (`AKP`).
    #[error("call context signer requires an ES256 (EC/P-256) or ML-DSA-65 (AKP) signing key")]
    UnsupportedAlgorithm,
    /// The signing key or provider carries a missing, blank, control-character,
    /// or oversized `kid`.
    #[error("call context signer requires a valid kid")]
    InvalidKeyId,
    /// The provider's `key_id()` does not match its `public_jwk().kid`.
    #[error("call context signer key id does not match its public JWK")]
    KeyIdMismatch,
    /// The provider's public JWK failed EC/P-256 or ML-DSA-65 public-key
    /// validation.
    #[error("call context signer public JWK is invalid")]
    InvalidPublicKey,
    /// The private JWK could not be validated as an ES256 or ML-DSA-65
    /// signing key.
    #[error("call context signing key is invalid")]
    InvalidSigningKey,
}

/// Failure while validating or signing a `Txn-Token` call context.
///
/// Every variant, formatted message, and [`Self::reason`] is value-free and
/// carries no token bytes, bearer values, subjects, party identifiers, or key
/// material.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Error)]
#[non_exhaustive]
pub enum CallContextSigningError {
    /// The signing inputs failed shared structural or lifetime validation.
    #[error(transparent)]
    InvalidClaims(#[from] CallContextValidationError),
    /// The accompanying bearer token value is empty or contains ASCII
    /// whitespace or control characters.
    #[error("call context bearer token is invalid")]
    InvalidBearer,
    /// The serialized claims payload exceeds the shared `Txn-Token` payload
    /// size bound.
    #[error("call context claims payload exceeds maximum size")]
    PayloadTooLarge,
    /// The encoded protected header or compact JWS exceeds the shared
    /// `Txn-Token` size bounds.
    #[error("call context token exceeds maximum size")]
    TokenTooLarge,
    /// The configured signing provider is not currently ready to sign.
    #[error("call context signer is not ready")]
    SignerNotReady,
    /// The signing provider's runtime algorithm or key id drifted from its
    /// validated configuration.
    #[error("call context signer metadata does not match its validated key")]
    SignerMetadataMismatch,
    /// The underlying signing operation failed.
    #[error("call context signing failed")]
    SigningFailed,
}

impl CallContextSigningError {
    /// Stable, value-free failure label for operator logs.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::InvalidClaims(error) => error.reason(),
            Self::InvalidBearer => "invalid-bearer",
            Self::PayloadTooLarge => "payload-too-large",
            Self::TokenTooLarge => "token-too-large",
            Self::SignerNotReady => "signer-not-ready",
            Self::SignerMetadataMismatch => "signer-metadata-mismatch",
            Self::SigningFailed => "signing-failed",
        }
    }
}

/// Verified person identity carried on direct-page and person-function call
/// contexts.
#[derive(Clone, Eq, PartialEq)]
pub struct CallContextPerson {
    pub sign_in_issuer: String,
    pub subject: String,
    pub sign_in: String,
}

impl fmt::Debug for CallContextPerson {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallContextPerson")
            .field("sign_in_issuer", &"<redacted>")
            .field("subject", &"<redacted>")
            .field("sign_in", &self.sign_in)
            .finish()
    }
}

/// Function metadata carried on every function call (`scope`, `req_wl`,
/// `tctx.declarationDigest`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallContextFunction {
    pub function: String,
    pub service: String,
    pub declaration_digest: String,
}

/// Non-person caller shape carried on service-function call contexts.
#[derive(Clone, Eq, PartialEq)]
pub enum CallContextService {
    /// Direct machine-admitted function call (`rctx.via = machine`).
    Machine {
        client: String,
        caller_role: Option<String>,
    },
    /// Scheduled round calling a function (`rctx.via = schedule`).
    Schedule {
        client: String,
        caller_role: Option<String>,
        run: RunCorrelation,
        schedule: Option<ScheduleContext>,
    },
    /// Queued webhook calling a function through a run
    /// (`rctx.via = webhook`, `delivery = queued`).
    QueuedWebhook {
        client: String,
        caller_role: Option<String>,
        run: RunCorrelation,
        event_id: String,
    },
    /// Inline webhook calling a function without a run
    /// (`rctx.via = webhook`, `delivery = inline`).
    InlineWebhook {
        /// Derived inline-webhook source identity
        /// (`urn:registry:service:<serviceId>:function:<functionId>`).
        subject: String,
        event_id: String,
    },
}

impl fmt::Debug for CallContextService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Machine { caller_role, .. } => formatter
                .debug_struct("Machine")
                .field("client", &"<redacted>")
                .field("caller_role", caller_role)
                .finish(),
            Self::Schedule {
                caller_role,
                run,
                schedule,
                ..
            } => formatter
                .debug_struct("Schedule")
                .field("client", &"<redacted>")
                .field("caller_role", caller_role)
                .field("run", run)
                .field("schedule", schedule)
                .finish(),
            Self::QueuedWebhook {
                caller_role,
                run,
                event_id,
                ..
            } => formatter
                .debug_struct("QueuedWebhook")
                .field("client", &"<redacted>")
                .field("caller_role", caller_role)
                .field("run", run)
                .field("event_id", event_id)
                .finish(),
            Self::InlineWebhook { event_id, .. } => formatter
                .debug_struct("InlineWebhook")
                .field("subject", &"<redacted>")
                .field("event_id", event_id)
                .finish(),
        }
    }
}

/// Closed set of typed call shapes permitted for signed `Txn-Token` contexts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallContextCall {
    /// A signed-in person calling a product directly on their own behalf.
    /// An empty set proves a sign-in without any roles at this audience.
    DirectPageWithRoles {
        person: CallContextPerson,
        person_roles: std::collections::BTreeSet<String>,
    },
    /// Direct page call while a party is chosen (`rctx.callerKind = person`,
    /// `rctx.via = page`, no function claims, no `tctx.serviceRole`).
    DirectPageParty {
        person: CallContextPerson,
        acting_for: ActingForContext,
    },
    /// Direct page call of a person who has chosen no party
    /// (`rctx.callerKind = person`, `rctx.via = page`, no function claims, no
    /// `tctx.serviceRole`, no `tctx.actingFor`). Only a verifier built with
    /// `CallContextVerifier::accept_direct_page_without_party` accepts it.
    DirectPage { person: CallContextPerson },
    /// Function call initiated by a signed-in person (`rctx.callerKind = person`,
    /// `rctx.via = page`).
    PersonFunction {
        person: CallContextPerson,
        function: CallContextFunction,
        /// Present when swapping `asService`, absent when swapping `asCaller`.
        service_role: Option<String>,
        /// Optional chosen party (destination rules remain with Session).
        acting_for: Option<ActingForContext>,
    },
    /// Function call initiated by a non-person caller (`rctx.callerKind = service`).
    ServiceFunction {
        service: CallContextService,
        function: CallContextFunction,
        /// Present when swapping `asService`, absent when swapping `asCaller`.
        service_role: Option<String>,
    },
}

/// Typed signing request for one `Txn-Token` call context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallContextSigningInput {
    /// Call identifier (`txn`, matching `Registry-Call-Id` / trace id).
    pub call_id: String,
    /// Product audience the accompanying bearer token targets (`tctx.audience`).
    pub audience: String,
    /// Typed caller and call shape.
    pub call: CallContextCall,
}

/// Claims beside a [`CallContextSigningInput`] that only some products read.
/// The default signs none of them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CallContextDetails {
    /// Identifier of this one context (`jti`), fresh for each context.
    pub context_id: Option<String>,
    /// Whether the person signed in at an external identity provider
    /// (`rctx.signInExternal`). Refused on a service's call.
    pub sign_in_external: Option<bool>,
    /// Issuer of this person's product tokens (`rctx.productIssuer`). Refused
    /// on a service's call.
    pub product_issuer: Option<String>,
}

impl CallContextSigningInput {
    fn to_claims(
        &self,
        details: &CallContextDetails,
        trust_domain: &str,
        ath: String,
        issued_at: i64,
        expires_at: i64,
    ) -> CallContextClaims {
        let mut claims = CallContextClaims {
            txn: self.call_id.clone(),
            jti: details.context_id.clone(),
            sub: String::new(),
            aud: trust_domain.to_owned(),
            iat: issued_at,
            exp: expires_at,
            nbf: None,
            ath,
            scope: None,
            req_wl: None,
            tctx: TransactionContext {
                audience: self.audience.clone(),
                declaration_digest: None,
                service_role: None,
                run: None,
                schedule: None,
                webhook: None,
                acting_for: None,
            },
            rctx: RequesterContext {
                caller_kind: CallContextCallerKind::Person,
                via: CallVia::Page,
                sign_in: None,
                sign_in_issuer: None,
                sign_in_external: details.sign_in_external,
                product_issuer: details.product_issuer.clone(),
                person_roles: None,
                caller_role: None,
            },
        };

        let apply_person = |claims: &mut CallContextClaims, person: &CallContextPerson| {
            claims.sub = person.subject.clone();
            claims.rctx.sign_in = Some(person.sign_in.clone());
            claims.rctx.sign_in_issuer = Some(person.sign_in_issuer.clone());
        };
        let apply_function = |claims: &mut CallContextClaims,
                              function: &CallContextFunction,
                              service_role: &Option<String>| {
            claims.scope = Some(function.function.clone());
            claims.req_wl = Some(function.service.clone());
            claims.tctx.declaration_digest = Some(function.declaration_digest.clone());
            claims.tctx.service_role = service_role.clone();
        };

        match &self.call {
            CallContextCall::DirectPage { person } => apply_person(&mut claims, person),
            CallContextCall::DirectPageWithRoles {
                person,
                person_roles,
            } => {
                apply_person(&mut claims, person);
                claims.rctx.person_roles = Some(person_roles.iter().cloned().collect());
            }
            CallContextCall::DirectPageParty { person, acting_for } => {
                apply_person(&mut claims, person);
                claims.tctx.acting_for = Some(acting_for.clone());
            }
            CallContextCall::PersonFunction {
                person,
                function,
                service_role,
                acting_for,
            } => {
                apply_person(&mut claims, person);
                apply_function(&mut claims, function, service_role);
                claims.tctx.acting_for = acting_for.clone();
            }
            CallContextCall::ServiceFunction {
                service,
                function,
                service_role,
            } => {
                apply_function(&mut claims, function, service_role);
                claims.rctx.caller_kind = CallContextCallerKind::Service;
                match service {
                    CallContextService::Machine {
                        client,
                        caller_role,
                    } => {
                        claims.sub = client.clone();
                        claims.rctx.via = CallVia::Machine;
                        claims.rctx.caller_role = caller_role.clone();
                    }
                    CallContextService::Schedule {
                        client,
                        caller_role,
                        run,
                        schedule,
                    } => {
                        claims.sub = client.clone();
                        claims.rctx.via = CallVia::Schedule;
                        claims.rctx.caller_role = caller_role.clone();
                        claims.tctx.run = Some(run.clone());
                        claims.tctx.schedule = schedule.clone();
                    }
                    CallContextService::QueuedWebhook {
                        client,
                        caller_role,
                        run,
                        event_id,
                    } => {
                        claims.sub = client.clone();
                        claims.rctx.via = CallVia::Webhook;
                        claims.rctx.caller_role = caller_role.clone();
                        claims.tctx.run = Some(run.clone());
                        claims.tctx.webhook = Some(WebhookContext {
                            event_id: event_id.clone(),
                            delivery: WebhookDelivery::Queued,
                        });
                    }
                    CallContextService::InlineWebhook { subject, event_id } => {
                        claims.sub = subject.clone();
                        claims.rctx.via = CallVia::Webhook;
                        claims.tctx.webhook = Some(WebhookContext {
                            event_id: event_id.clone(),
                            delivery: WebhookDelivery::Inline,
                        });
                    }
                }
            }
        }

        claims
    }
}

/// Signed `Txn-Token` compact JWS output with redacted [`fmt::Debug`].
#[derive(Clone)]
pub struct SignedCallContext {
    token: String,
    issued_at: i64,
    expires_at: i64,
    key_id: String,
}

impl SignedCallContext {
    /// The compact JWS token value for the `Txn-Token` header.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.token
    }

    /// Consume this wrapper and return the compact JWS string.
    #[must_use]
    pub fn into_token(self) -> String {
        self.token
    }

    /// The `iat` timestamp signed into the token.
    #[must_use]
    pub const fn issued_at(&self) -> i64 {
        self.issued_at
    }

    /// The `exp` timestamp signed into the token.
    #[must_use]
    pub const fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// The `kid` written into the protected header.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

impl fmt::Debug for SignedCallContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignedCallContext")
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Shared signer for typed `Txn-Token` call contexts, over an ES256 or an
/// ML-DSA-65 key.
#[derive(Clone)]
pub struct CallContextSigner {
    trust_domain: String,
    key_id: String,
    algorithm: SigningAlgorithm,
    public_jwk: PublicJwk,
    provider: Arc<dyn SigningProvider>,
}

impl fmt::Debug for CallContextSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallContextSigner")
            .field("trust_domain", &self.trust_domain)
            .field("algorithm", &self.algorithm)
            .field("readiness", &self.provider.readiness())
            .finish_non_exhaustive()
    }
}

fn is_valid_signing_bearer(bearer: &str) -> bool {
    !bearer.is_empty()
        && !bearer.bytes().any(|byte| byte.is_ascii_whitespace())
        && !bearer.chars().any(char::is_control)
}

fn validate_signer_trust_domain(
    trust_domain: impl Into<String>,
) -> Result<String, CallContextSignerConfigError> {
    let trust_domain = trust_domain.into();
    if !is_valid_trust_domain(&trust_domain) {
        return Err(CallContextSignerConfigError::InvalidTrustDomain);
    }
    Ok(trust_domain)
}

/// Whether a key's `kty`, `crv` and explicit `alg` name a call-context
/// algorithm: ES256 over `EC` / `P-256`, or ML-DSA-65 over RFC 9964 `AKP`.
fn is_call_context_key_shape(
    algorithm: SigningAlgorithm,
    kty: &str,
    crv: Option<&str>,
    alg: Option<&str>,
) -> bool {
    match algorithm {
        SigningAlgorithm::Es256 => kty == "EC" && crv == Some("P-256") && alg == Some("ES256"),
        SigningAlgorithm::MlDsa65 => kty == "AKP" && crv.is_none() && alg == Some("ML-DSA-65"),
        _ => false,
    }
}

fn validate_public_jwk(
    key_id: &str,
    algorithm: SigningAlgorithm,
    public_jwk: &PublicJwk,
) -> Result<PublicJwk, CallContextSignerConfigError> {
    if public_jwk.kid.as_deref() != Some(key_id) {
        return Err(CallContextSignerConfigError::KeyIdMismatch);
    }
    if !is_call_context_key_shape(
        algorithm,
        &public_jwk.kty,
        public_jwk.crv.as_deref(),
        public_jwk.alg.as_deref(),
    ) {
        return Err(CallContextSignerConfigError::UnsupportedAlgorithm);
    }
    let serialized = serde_json::to_string(public_jwk)
        .map_err(|_| CallContextSignerConfigError::InvalidPublicKey)?;
    let validated = PublicJwk::parse(&serialized)
        .map_err(|_| CallContextSignerConfigError::InvalidPublicKey)?;
    if validated.algorithm().ok() != Some(algorithm) {
        return Err(CallContextSignerConfigError::UnsupportedAlgorithm);
    }
    Ok(validated)
}

fn protected_header_within_limit(key_id: &str, algorithm: SigningAlgorithm) -> bool {
    let mut header = Map::new();
    header.insert(
        "typ".to_owned(),
        Value::String(CALL_CONTEXT_TOKEN_TYPE.to_owned()),
    );
    header.insert(
        "alg".to_owned(),
        Value::String(algorithm.jwa_name().to_owned()),
    );
    header.insert("kid".to_owned(), Value::String(key_id.to_owned()));
    serde_json::to_vec(&Value::Object(header))
        .is_ok_and(|bytes| bytes.len() <= CALL_CONTEXT_JWS_LIMITS.max_header_bytes)
}

impl CallContextSigner {
    /// Construct a signer pinned to `trust_domain` and an ES256 or ML-DSA-65
    /// [`SigningProvider`].
    pub fn new(
        trust_domain: impl Into<String>,
        provider: Arc<dyn SigningProvider>,
    ) -> Result<Self, CallContextSignerConfigError> {
        let trust_domain = validate_signer_trust_domain(trust_domain)?;
        Self::with_validated_trust_domain(trust_domain, provider)
    }

    /// Construct a signer pinned to `trust_domain` from an in-memory ES256 or
    /// ML-DSA-65 [`PrivateJwk`].
    pub fn from_private_jwk(
        trust_domain: impl Into<String>,
        key: PrivateJwk,
    ) -> Result<Self, CallContextSignerConfigError> {
        let trust_domain = validate_signer_trust_domain(trust_domain)?;
        let shape_matches = key.algorithm().is_ok_and(|algorithm| {
            is_call_context_key_shape(algorithm, &key.kty, key.crv.as_deref(), key.alg.as_deref())
        });
        if !shape_matches {
            return Err(CallContextSignerConfigError::UnsupportedAlgorithm);
        }
        if !key.kid.as_deref().is_some_and(is_valid_kid) {
            return Err(CallContextSignerConfigError::InvalidKeyId);
        }
        let local = LocalJwkSigner::new(key)
            .map_err(|_| CallContextSignerConfigError::InvalidSigningKey)?;
        Self::with_validated_trust_domain(trust_domain, Arc::new(local))
    }

    fn with_validated_trust_domain(
        trust_domain: String,
        provider: Arc<dyn SigningProvider>,
    ) -> Result<Self, CallContextSignerConfigError> {
        let algorithm = provider.algorithm();
        if !CALL_CONTEXT_ALGORITHMS.contains(&algorithm) {
            return Err(CallContextSignerConfigError::UnsupportedAlgorithm);
        }
        let key_id = provider.key_id();
        if !is_valid_kid(key_id) || !protected_header_within_limit(key_id, algorithm) {
            return Err(CallContextSignerConfigError::InvalidKeyId);
        }
        let public_jwk = validate_public_jwk(key_id, algorithm, &provider.public_jwk())?;
        Ok(Self {
            trust_domain,
            key_id: key_id.to_owned(),
            algorithm,
            public_jwk,
            provider,
        })
    }

    /// Configured trust domain (`aud`).
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Validated signing key identifier (`kid`).
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Validated public JWK corresponding to the active signing key.
    #[must_use]
    pub const fn public_jwk(&self) -> &PublicJwk {
        &self.public_jwk
    }

    /// Current readiness reported by the underlying [`SigningProvider`].
    #[must_use]
    pub fn readiness(&self) -> KeyReadiness {
        self.provider.readiness()
    }

    /// Sign a typed call context using the current wall clock and a caller-chosen
    /// lifetime in seconds (`1..=MAX_CALL_CONTEXT_LIFETIME_SECS`).
    pub async fn sign(
        &self,
        input: &CallContextSigningInput,
        bearer: &str,
        lifetime_secs: i64,
    ) -> Result<SignedCallContext, CallContextSigningError> {
        validate_lifetime(0, lifetime_secs)?;
        let issued_at = Utc::now().timestamp();
        let expires_at =
            issued_at
                .checked_add(lifetime_secs)
                .ok_or(CallContextSigningError::InvalidClaims(
                    CallContextValidationError::LifetimeExceedsMaximum,
                ))?;
        self.sign_at(input, bearer, issued_at, expires_at).await
    }

    /// Sign a typed call context for explicit `issued_at` (`iat`) and
    /// `expires_at` (`exp`) Unix timestamps in seconds.
    pub async fn sign_at(
        &self,
        input: &CallContextSigningInput,
        bearer: &str,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<SignedCallContext, CallContextSigningError> {
        self.sign_detailed_at(
            input,
            &CallContextDetails::default(),
            bearer,
            issued_at,
            expires_at,
        )
        .await
    }

    /// Sign as [`Self::sign_at`] does, with `details` beside the input.
    pub async fn sign_detailed_at(
        &self,
        input: &CallContextSigningInput,
        details: &CallContextDetails,
        bearer: &str,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<SignedCallContext, CallContextSigningError> {
        if !is_valid_signing_bearer(bearer) {
            return Err(CallContextSigningError::InvalidBearer);
        }

        let claims = input.to_claims(
            details,
            &self.trust_domain,
            access_token_hash(bearer),
            issued_at,
            expires_at,
        );
        claims.validate_structure_with(match input.call {
            CallContextCall::DirectPageWithRoles { .. } => DirectPageCalls::FlowRoles,
            CallContextCall::DirectPage { .. } => DirectPageCalls::WithOrWithoutParty,
            CallContextCall::DirectPageParty { .. }
            | CallContextCall::PersonFunction { .. }
            | CallContextCall::ServiceFunction { .. } => DirectPageCalls::WithParty,
        })?;

        let payload =
            serde_json::to_vec(&claims).map_err(|_| CallContextSigningError::SigningFailed)?;
        if payload.len() > CALL_CONTEXT_JWS_LIMITS.max_payload_bytes {
            return Err(CallContextSigningError::PayloadTooLarge);
        }

        if !self.provider.readiness().is_ready() {
            return Err(CallContextSigningError::SignerNotReady);
        }
        if self.provider.algorithm() != self.algorithm || self.provider.key_id() != self.key_id {
            return Err(CallContextSigningError::SignerMetadataMismatch);
        }

        let mut extra_header = Map::new();
        extra_header.insert(
            "typ".to_owned(),
            Value::String(CALL_CONTEXT_TOKEN_TYPE.to_owned()),
        );
        let token = sign_compact_jws(extra_header, &payload, self.provider.as_ref())
            .await
            .map_err(|_| CallContextSigningError::SigningFailed)?;
        if token.len() > CALL_CONTEXT_JWS_LIMITS.max_compact_bytes {
            return Err(CallContextSigningError::TokenTooLarge);
        }

        Ok(SignedCallContext {
            token,
            issued_at,
            expires_at,
            key_id: self.key_id.clone(),
        })
    }
}

#[cfg(test)]
mod tests;
