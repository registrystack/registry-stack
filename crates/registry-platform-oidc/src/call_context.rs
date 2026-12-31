// SPDX-License-Identifier: Apache-2.0
//! Shared wire claims and pure structural and clock validation for signed
//! `Txn-Token` call contexts.
//!
//! This module owns the JSON wire shape shared by Session, Functions, and
//! product verifiers, together with the claim-pair lifetime ceiling
//! ([`MAX_CALL_CONTEXT_LIFETIME_SECS`]) and fixed clock leeway
//! ([`CALL_CONTEXT_CLOCK_LEEWAY_SECS`]). No `iss` claim is declared or emitted,
//! `nbf` is absent by default and omitted when absent, and unknown claims are
//! ignored on deserialization.

use std::fmt;

use registry_platform_authcommon::FailedCheck;
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum permitted lifetime (`exp - iat`) of a signed `Txn-Token` call
/// context, in seconds.
///
/// [`validate_lifetime`] and [`CallContextClaims::validate_structure`] check
/// the claim-pair duration rule `1 <= exp - iat <= MAX_CALL_CONTEXT_LIFETIME_SECS`
/// with overflow-safe integer arithmetic, giving signer and verifier callers
/// one shared check. This bounds only the duration between `iat` and `exp` and
/// receives no clock leeway. Checking `exp`, `iat`, and optional `nbf` against
/// a verifier clock is handled by [`CallContextClaims::validate_at`].
pub const MAX_CALL_CONTEXT_LIFETIME_SECS: i64 = 60;

/// Fixed clock leeway, in seconds, applied when checking `exp`, `iat`, and
/// optional `nbf` on a verified `Txn-Token` call context.
///
/// [`CallContextClaims::validate_at`] applies this fixed bound equally to `exp`
/// (`now <= exp + 30`), `iat` (`iat <= now + 30`), and optional `nbf`
/// (`nbf <= now + 30`) against an explicit `now` timestamp. It is not an
/// operator setting and never relaxes the claim-pair duration rule
/// (`1 <= exp - iat <= MAX_CALL_CONTEXT_LIFETIME_SECS`).
pub const CALL_CONTEXT_CLOCK_LEEWAY_SECS: i64 = 30;

/// Shared wire claims of a signed `Txn-Token` call context.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
pub struct CallContextClaims {
    /// Call identifier (`Registry-Call-Id` / trace id).
    pub txn: String,
    /// Identifier of this one signed context. Contexts of the same function
    /// call share `txn` and differ here, so a product can refuse a second use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Subject: verified person subject, admitted client id, or derived inline-webhook URN.
    pub sub: String,
    /// Trust domain (the service's public origin).
    pub aud: String,
    /// Issued-at Unix timestamp in seconds.
    pub iat: i64,
    /// Expiration Unix timestamp in seconds. Must satisfy
    /// `1 <= exp - iat <= MAX_CALL_CONTEXT_LIFETIME_SECS` (distinct from
    /// wall-clock expiry verification).
    pub exp: i64,
    /// Optional not-before Unix timestamp in seconds. Absent by default and
    /// omitted when serialized as `None`; when present, clock validation
    /// enforces `nbf <= now + CALL_CONTEXT_CLOCK_LEEWAY_SECS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    /// Base64url SHA-256 hash of the exact bearer token sent with this request.
    pub ath: String,
    /// Function identifier on function calls; omitted on direct page calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Service identifier on function calls; omitted on direct page calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req_wl: Option<String>,
    /// Transaction context claims (`tctx`).
    pub tctx: TransactionContext,
    /// Requester context claims (`rctx`).
    pub rctx: RequesterContext,
}

impl fmt::Debug for CallContextClaims {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallContextClaims")
            .field("txn", &self.txn)
            .field("jti", &self.jti)
            .field("sub", &"<redacted>")
            .field("aud", &self.aud)
            .field("iat", &self.iat)
            .field("exp", &self.exp)
            .field("nbf", &self.nbf)
            .field("ath", &"<redacted>")
            .field("scope", &self.scope)
            .field("req_wl", &self.req_wl)
            .field("tctx", &self.tctx)
            .field("rctx", &self.rctx)
            .finish()
    }
}

/// Transaction-context claims carried under `tctx`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionContext {
    /// Product audience the accompanying bearer token targets.
    pub audience: String,
    /// Digest of the admitted function declaration on function calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_digest: Option<String>,
    /// Service role used when a function calls a product `asService`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_role: Option<String>,
    /// Run correlation when the call originates from a run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<RunCorrelation>,
    /// Schedule trigger metadata for a scheduled round.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<ScheduleContext>,
    /// Webhook delivery metadata for a queued or inline webhook call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook: Option<WebhookContext>,
    /// Chosen party when acting for a party under a BReg register.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<ActingForContext>,
}

/// Run correlation carried under `tctx.run`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunCorrelation {
    pub id: String,
    pub step: String,
    pub attempt: u32,
}

/// Schedule trigger metadata carried under `tctx.schedule`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleContext {
    /// Scheduled occurrence instant in RFC 3339 UTC format.
    pub occurrence: String,
}

/// Webhook delivery metadata carried under `tctx.webhook`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookContext {
    pub event_id: String,
    pub delivery: WebhookDelivery,
}

/// Closed delivery mode vocabulary for `tctx.webhook.delivery`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookDelivery {
    Queued,
    Inline,
}

impl WebhookDelivery {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Inline => "inline",
        }
    }
}

/// Acting-for party selection carried under `tctx.actingFor`.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActingForContext {
    /// BReg audience that holds the party.
    pub register: String,
    /// Canonical lowercase UUID of the party.
    pub party: String,
}

impl fmt::Debug for ActingForContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ActingForContext")
            .field("register", &self.register)
            .field("party", &"<redacted>")
            .finish()
    }
}

/// Requester-context claims carried under `rctx`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequesterContext {
    pub caller_kind: CallContextCallerKind,
    pub via: CallVia,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_issuer: Option<String>,
    /// Whether the person signed in at an external identity provider. The
    /// signed issuer and subject are then that provider's, and no product
    /// token carries them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_external: Option<bool>,
    /// The issuer of the product tokens of this person. With the subject it is
    /// the name under which a product knows them, also when an external
    /// identity provider signed them in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_issuer: Option<String>,
    /// Roles proved for a direct page call. An empty list means no roles.
    /// Calls without a role proof omit this member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_roles: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_role: Option<String>,
}

/// Closed caller-kind vocabulary for `rctx.callerKind`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallContextCallerKind {
    Person,
    Service,
}

impl CallContextCallerKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Service => "service",
        }
    }
}

/// Closed handler-entry vocabulary for `rctx.via`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallVia {
    Page,
    Machine,
    Schedule,
    Webhook,
}

impl CallVia {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Page => "page",
            Self::Machine => "machine",
            Self::Schedule => "schedule",
            Self::Webhook => "webhook",
        }
    }
}

/// Request header naming the represented party (`recordId` UUID).
pub const ACTING_FOR_HEADER: &str = "registry-acting-for";

/// Request header naming the stated actor when a service states a represented
/// party.
pub const ACTING_FOR_ACTOR_HEADER: &str = "registry-acting-for-actor";

/// Machine-readable problem code returned with HTTP 403 when a route that does
/// not handle a represented party receives an acting-for header.
pub const ACTING_FOR_UNSUPPORTED_CODE: &str = "acting-for.unsupported";

/// Refusal returned when a route that does not handle a represented party
/// receives `Registry-Acting-For` or `Registry-Acting-For-Actor`.
///
/// Carries no header values so diagnostics and logs remain value-free.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Error)]
#[error("acting-for headers are not supported on this route")]
pub struct ActingForUnsupported;

impl ActingForUnsupported {
    /// Machine-readable problem code for this refusal (`acting-for.unsupported`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        ACTING_FOR_UNSUPPORTED_CODE
    }

    /// HTTP status code for this refusal (`403 Forbidden`).
    #[must_use]
    pub const fn http_status(self) -> u16 {
        403
    }

    /// Shared admission check for operator refusal metrics and logs.
    #[must_use]
    pub const fn failed_check(self) -> FailedCheck {
        FailedCheck::Operation
    }
}

/// Refuse any request carrying `Registry-Acting-For` or
/// `Registry-Acting-For-Actor` (including empty, non-UTF-8, or repeated
/// headers) on a route that does not handle a represented party.
///
/// Callers run this guard after successful bearer authentication and before
/// route-specific handler work, regardless of whether a call-context key is
/// configured.
pub fn refuse_unsupported_acting_for(headers: &HeaderMap) -> Result<(), ActingForUnsupported> {
    if headers.contains_key(ACTING_FOR_HEADER) || headers.contains_key(ACTING_FOR_ACTOR_HEADER) {
        return Err(ActingForUnsupported);
    }
    Ok(())
}

mod signing;
mod validation;
mod verification;

pub use signing::{
    CallContextCall, CallContextDetails, CallContextFunction, CallContextPerson,
    CallContextService, CallContextSigner, CallContextSignerConfigError, CallContextSigningError,
    CallContextSigningInput, SignedCallContext,
};
pub use validation::{validate_lifetime, CallContextValidationError};
pub(crate) use verification::is_call_context_token_type;
pub use verification::{
    access_token_hash, CallContextKeySet, CallContextKeySetError, CallContextVerificationError,
    CallContextVerifier, CallContextVerifierConfigError, ForwardedCallContext, VerifiedCallContext,
    VerifiedCallContextSubject, VerifiedFunctionCall, VerifiedPersonSubject,
    VerifiedServiceSubject, CALL_CONTEXT_INVALID_CODE, CALL_CONTEXT_TOKEN_TYPE, TXN_TOKEN_HEADER,
};

#[cfg(test)]
mod tests;
