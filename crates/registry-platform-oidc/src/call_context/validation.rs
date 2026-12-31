// SPDX-License-Identifier: Apache-2.0
//! Pure structural, lifetime, and fixed-leeway clock validation for
//! [`CallContextClaims`].
//!
//! This module validates the claim shape, cross-field rules, the claim-pair
//! lifetime bound (`1 <= exp - iat <= MAX_CALL_CONTEXT_LIFETIME_SECS`), and
//! explicit-`now` clock checks using the fixed
//! [`CALL_CONTEXT_CLOCK_LEEWAY_SECS`] window defined by the shared call-context
//! contract. Passing these checks never grants access and does not verify a
//! cryptographic signature, audience, bearer hash, destination rule, bearer
//! swap mode (`asService` vs `asCaller`), client role admission, or caller
//! authorization.

use chrono::DateTime;
use registry_platform_config::is_sha256_label;
use thiserror::Error;
use uuid::Uuid;

use super::{
    ActingForContext, CallContextCallerKind, CallContextClaims, CallVia, RunCorrelation,
    ScheduleContext, WebhookDelivery, CALL_CONTEXT_CLOCK_LEEWAY_SECS,
    MAX_CALL_CONTEXT_LIFETIME_SECS,
};

const _: () = assert!(CALL_CONTEXT_CLOCK_LEEWAY_SECS >= 0);

/// Structural, lifetime, or clock validation failure on [`CallContextClaims`].
///
/// Every variant and formatted message carries only fixed claim names, never
/// claim values, so operator logs can name the failed check safely.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Error)]
#[non_exhaustive]
pub enum CallContextValidationError {
    /// A required or present claim carries an empty, blank, or malformed value.
    #[error("call context claim `{0}` is invalid")]
    InvalidClaimValue(&'static str),

    /// `rctx.callerKind` and `rctx.via` do not form an allowed pair.
    #[error("call context rctx.callerKind and rctx.via pair is not allowed")]
    DisallowedCallerKindViaPair,

    /// Function claims (`scope`, `req_wl`, `tctx.declarationDigest`) are only partly present.
    #[error("call context function claims must appear all together or not at all")]
    PartialFunctionClaims,

    /// A service call omitted the required function claims.
    #[error("call context is missing required function claims")]
    MissingFunctionClaims,

    /// A required claim for this call shape is absent.
    #[error("call context is missing required claim `{0}`")]
    MissingRequiredClaim(&'static str),

    /// A claim is not allowed for this call shape.
    #[error("call context claim `{0}` is not allowed for this call shape")]
    DisallowedClaim(&'static str),

    /// `tctx.actingFor` is only allowed when `rctx.callerKind` is `person`.
    #[error("call context claim `tctx.actingFor` requires rctx.callerKind `person`")]
    ActingForRequiresPerson,

    /// A queued webhook requires `tctx.run`.
    #[error("queued webhook call context requires `tctx.run`")]
    QueuedWebhookMissingRun,

    /// An inline webhook must not carry `tctx.run`.
    #[error("inline webhook call context must not carry `tctx.run`")]
    InlineWebhookDisallowsRun,

    /// Claim lifetime (`exp - iat`) is zero or negative (including negative
    /// integer overflow when `exp < iat`).
    #[error("call context lifetime (`exp - iat`) must be positive")]
    NonPositiveLifetime,

    /// Claim lifetime (`exp - iat`) exceeds [`MAX_CALL_CONTEXT_LIFETIME_SECS`]
    /// seconds (including positive integer overflow when `exp > iat`).
    #[error("call context lifetime (`exp - iat`) exceeds maximum of 60 seconds")]
    LifetimeExceedsMaximum,

    /// Token `exp` is more than [`CALL_CONTEXT_CLOCK_LEEWAY_SECS`] seconds in
    /// the past (`now > exp + 30`).
    #[error("call context is expired")]
    Expired,

    /// Token `iat` is more than [`CALL_CONTEXT_CLOCK_LEEWAY_SECS`] seconds in
    /// the future (`iat > now + 30`).
    #[error("call context `iat` is in the future")]
    IssuedInFuture,

    /// Optional token `nbf` is more than [`CALL_CONTEXT_CLOCK_LEEWAY_SECS`]
    /// seconds in the future (`nbf > now + 30`).
    #[error("call context `nbf` is not yet valid")]
    NotYetValid,
}

impl CallContextValidationError {
    /// Stable, value-free reason label for operator logs.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::InvalidClaimValue(_) => "invalid-claim-value",
            Self::DisallowedCallerKindViaPair => "disallowed-caller-kind-via",
            Self::PartialFunctionClaims => "partial-function-claims",
            Self::MissingFunctionClaims => "missing-function-claims",
            Self::MissingRequiredClaim(_) => "missing-required-claim",
            Self::DisallowedClaim(_) => "disallowed-claim",
            Self::ActingForRequiresPerson => "acting-for-requires-person",
            Self::QueuedWebhookMissingRun => "queued-webhook-missing-run",
            Self::InlineWebhookDisallowsRun => "inline-webhook-disallows-run",
            Self::NonPositiveLifetime => "non-positive-lifetime",
            Self::LifetimeExceedsMaximum => "lifetime-exceeds-maximum",
            Self::Expired => "expired",
            Self::IssuedInFuture => "issued-in-future",
            Self::NotYetValid => "not-yet-valid",
        }
    }
}

/// Validate that a call-context lifetime (`exp - iat`) is positive and at most
/// [`MAX_CALL_CONTEXT_LIFETIME_SECS`] seconds.
///
/// This enforces only the duration constraint between the `iat` and `exp`
/// claims using overflow-safe integer arithmetic so the signer and verifier
/// share one rule. It does not read a clock, apply clock skew, or check whether
/// a token is expired at the current time.
pub const fn validate_lifetime(iat: i64, exp: i64) -> Result<(), CallContextValidationError> {
    if exp <= iat {
        return Err(CallContextValidationError::NonPositiveLifetime);
    }
    match exp.checked_sub(iat) {
        Some(lifetime_secs) if lifetime_secs <= MAX_CALL_CONTEXT_LIFETIME_SECS => Ok(()),
        _ => Err(CallContextValidationError::LifetimeExceedsMaximum),
    }
}

/// Returns `true` iff `lhs > rhs + CALL_CONTEXT_CLOCK_LEEWAY_SECS` over
/// unbounded integers without overflowing `i64`.
const fn exceeds_by_more_than_leeway(lhs: i64, rhs: i64) -> bool {
    match rhs.checked_add(CALL_CONTEXT_CLOCK_LEEWAY_SECS) {
        Some(limit) => lhs > limit,
        None => false,
    }
}

/// Whether a direct page call may come without a chosen party. Every signer
/// and verifier asks for a party until it states otherwise.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum DirectPageCalls {
    #[default]
    WithParty,
    WithOrWithoutParty,
    FlowRoles,
}

impl CallContextClaims {
    /// Validate the structural, cross-field, and claim-pair lifetime rules for
    /// a call context.
    ///
    /// This checks the claim shape, cross-field combinations, and that
    /// `exp - iat` is positive and at most [`MAX_CALL_CONTEXT_LIFETIME_SECS`]
    /// seconds. It does not verify cryptographic signatures, clock-based expiry
    /// against a wall clock, audiences, bearer hashes, destination rules, or
    /// caller access. A direct page call must name its chosen party.
    pub fn validate_structure(&self) -> Result<(), CallContextValidationError> {
        self.validate_structure_with(DirectPageCalls::WithParty)
    }

    pub(super) fn validate_structure_with(
        &self,
        direct: DirectPageCalls,
    ) -> Result<(), CallContextValidationError> {
        require_non_blank_text(&self.txn, "txn")?;
        require_optional_non_blank_text(self.jti.as_deref(), "jti")?;
        require_non_blank_text(&self.sub, "sub")?;
        require_non_blank_text(&self.aud, "aud")?;
        validate_lifetime(self.iat, self.exp)?;
        require_non_blank_text(&self.ath, "ath")?;
        require_non_blank_text(&self.tctx.audience, "tctx.audience")?;

        match self.rctx.caller_kind {
            CallContextCallerKind::Person => {
                if self.rctx.via != CallVia::Page {
                    return Err(CallContextValidationError::DisallowedCallerKindViaPair);
                }
                let is_function = self.validate_function_claims()?;
                self.validate_person_page(is_function, direct)
            }
            CallContextCallerKind::Service => {
                if self.rctx.via == CallVia::Page {
                    return Err(CallContextValidationError::DisallowedCallerKindViaPair);
                }
                let is_function = self.validate_function_claims()?;
                self.validate_service_call(is_function)
            }
        }
    }

    /// Validate structural rules, the strict `1..=60` second lifetime bound,
    /// and the fixed-leeway clock rules against an explicit `now` Unix
    /// timestamp in seconds.
    ///
    /// Runs [`Self::validate_structure`] once (enforcing [`validate_lifetime`]
    /// with no leeway), then enforces:
    /// - `now <= exp + CALL_CONTEXT_CLOCK_LEEWAY_SECS` (`Expired` / `"expired"`),
    /// - `iat <= now + CALL_CONTEXT_CLOCK_LEEWAY_SECS` (`IssuedInFuture` / `"issued-in-future"`),
    /// - when `nbf` is `Some(not_before)`,
    ///   `not_before <= now + CALL_CONTEXT_CLOCK_LEEWAY_SECS` (`NotYetValid` / `"not-yet-valid"`).
    ///
    /// Passing this check does not verify cryptographic signatures, audiences,
    /// bearer hashes, destination rules, or caller access.
    pub fn validate_at(&self, now: i64) -> Result<(), CallContextValidationError> {
        self.validate_at_with(now, DirectPageCalls::WithParty)
    }

    pub(super) fn validate_at_with(
        &self,
        now: i64,
        direct: DirectPageCalls,
    ) -> Result<(), CallContextValidationError> {
        self.validate_structure_with(direct)?;
        if exceeds_by_more_than_leeway(now, self.exp) {
            return Err(CallContextValidationError::Expired);
        }
        if exceeds_by_more_than_leeway(self.iat, now) {
            return Err(CallContextValidationError::IssuedInFuture);
        }
        if let Some(not_before) = self.nbf {
            if exceeds_by_more_than_leeway(not_before, now) {
                return Err(CallContextValidationError::NotYetValid);
            }
        }
        Ok(())
    }

    fn validate_function_claims(&self) -> Result<bool, CallContextValidationError> {
        match (
            self.scope.as_deref(),
            self.req_wl.as_deref(),
            self.tctx.declaration_digest.as_deref(),
        ) {
            (Some(scope), Some(req_wl), Some(digest)) => {
                require_non_blank_text(scope, "scope")?;
                require_non_blank_text(req_wl, "req_wl")?;
                if !is_sha256_label(digest) {
                    return Err(CallContextValidationError::InvalidClaimValue(
                        "tctx.declarationDigest",
                    ));
                }
                Ok(true)
            }
            (None, None, None) => Ok(false),
            _ => Err(CallContextValidationError::PartialFunctionClaims),
        }
    }

    fn validate_person_page(
        &self,
        is_function: bool,
        direct: DirectPageCalls,
    ) -> Result<(), CallContextValidationError> {
        let sign_in = self.rctx.sign_in.as_deref().ok_or(
            CallContextValidationError::MissingRequiredClaim("rctx.signIn"),
        )?;
        require_non_blank_text(sign_in, "rctx.signIn")?;

        let sign_in_issuer = self.rctx.sign_in_issuer.as_deref().ok_or(
            CallContextValidationError::MissingRequiredClaim("rctx.signInIssuer"),
        )?;
        require_non_blank_text(sign_in_issuer, "rctx.signInIssuer")?;
        require_optional_non_blank_text(self.rctx.product_issuer.as_deref(), "rctx.productIssuer")?;

        forbid_present(&self.rctx.caller_role, "rctx.callerRole")?;
        forbid_present(&self.tctx.run, "tctx.run")?;
        forbid_present(&self.tctx.schedule, "tctx.schedule")?;
        forbid_present(&self.tctx.webhook, "tctx.webhook")?;

        if is_function {
            forbid_present(&self.rctx.person_roles, "rctx.personRoles")?;
            require_optional_non_blank_text(self.tctx.service_role.as_deref(), "tctx.serviceRole")?;
        } else {
            forbid_present(&self.tctx.service_role, "tctx.serviceRole")?;
            if let Some(roles) = &self.rctx.person_roles {
                self.jti
                    .as_ref()
                    .ok_or(CallContextValidationError::MissingRequiredClaim("jti"))?;
                self.rctx.sign_in_external.ok_or(
                    CallContextValidationError::MissingRequiredClaim("rctx.signInExternal"),
                )?;
                self.rctx.product_issuer.as_ref().ok_or(
                    CallContextValidationError::MissingRequiredClaim("rctx.productIssuer"),
                )?;
                if !roles.is_sorted_by(|left, right| left < right)
                    || roles
                        .iter()
                        .any(|role| !is_non_blank_text(role) || role.contains(char::is_whitespace))
                {
                    return Err(CallContextValidationError::InvalidClaimValue(
                        "rctx.personRoles",
                    ));
                }
                if direct != DirectPageCalls::FlowRoles {
                    return Err(CallContextValidationError::DisallowedClaim(
                        "rctx.personRoles",
                    ));
                }
            } else if self.tctx.acting_for.is_none()
                && direct != DirectPageCalls::WithOrWithoutParty
            {
                return Err(CallContextValidationError::MissingRequiredClaim(
                    "tctx.actingFor",
                ));
            }
        }
        if let Some(acting_for) = &self.tctx.acting_for {
            acting_for.validate_structure()?;
        }
        Ok(())
    }

    fn validate_service_call(&self, is_function: bool) -> Result<(), CallContextValidationError> {
        if !is_function {
            return Err(CallContextValidationError::MissingFunctionClaims);
        }
        if self.tctx.acting_for.is_some() {
            return Err(CallContextValidationError::ActingForRequiresPerson);
        }
        forbid_present(&self.rctx.sign_in, "rctx.signIn")?;
        forbid_present(&self.rctx.sign_in_issuer, "rctx.signInIssuer")?;
        forbid_present(&self.rctx.sign_in_external, "rctx.signInExternal")?;
        forbid_present(&self.rctx.product_issuer, "rctx.productIssuer")?;
        forbid_present(&self.rctx.person_roles, "rctx.personRoles")?;
        // Every function call can swap `asService` (with `tctx.serviceRole`) or
        // `asCaller` (without it); pure structural validation cannot observe
        // bearer selection and therefore validates `tctx.serviceRole` when present.
        require_optional_non_blank_text(self.tctx.service_role.as_deref(), "tctx.serviceRole")?;

        match self.rctx.via {
            CallVia::Machine => {
                require_optional_non_blank_text(
                    self.rctx.caller_role.as_deref(),
                    "rctx.callerRole",
                )?;
                forbid_present(&self.tctx.run, "tctx.run")?;
                forbid_present(&self.tctx.schedule, "tctx.schedule")?;
                forbid_present(&self.tctx.webhook, "tctx.webhook")
            }
            CallVia::Schedule => {
                require_optional_non_blank_text(
                    self.rctx.caller_role.as_deref(),
                    "rctx.callerRole",
                )?;
                forbid_present(&self.tctx.webhook, "tctx.webhook")?;
                let run = self
                    .tctx
                    .run
                    .as_ref()
                    .ok_or(CallContextValidationError::MissingRequiredClaim("tctx.run"))?;
                validate_run(run)?;
                if let Some(schedule) = self.tctx.schedule.as_ref() {
                    validate_schedule(schedule)?;
                }
                Ok(())
            }
            CallVia::Webhook => {
                forbid_present(&self.tctx.schedule, "tctx.schedule")?;
                let webhook = self.tctx.webhook.as_ref().ok_or(
                    CallContextValidationError::MissingRequiredClaim("tctx.webhook"),
                )?;
                require_non_blank_text(&webhook.event_id, "tctx.webhook.eventId")?;
                match webhook.delivery {
                    WebhookDelivery::Queued => {
                        require_optional_non_blank_text(
                            self.rctx.caller_role.as_deref(),
                            "rctx.callerRole",
                        )?;
                        let run = self
                            .tctx
                            .run
                            .as_ref()
                            .ok_or(CallContextValidationError::QueuedWebhookMissingRun)?;
                        validate_run(run)
                    }
                    WebhookDelivery::Inline => {
                        forbid_present(&self.rctx.caller_role, "rctx.callerRole")?;
                        if self.tctx.run.is_some() {
                            return Err(CallContextValidationError::InlineWebhookDisallowsRun);
                        }
                        Ok(())
                    }
                }
            }
            CallVia::Page => Err(CallContextValidationError::DisallowedCallerKindViaPair),
        }
    }
}

fn forbid_present<T>(
    value: &Option<T>,
    field: &'static str,
) -> Result<(), CallContextValidationError> {
    if value.is_some() {
        return Err(CallContextValidationError::DisallowedClaim(field));
    }
    Ok(())
}

fn require_optional_non_blank_text(
    value: Option<&str>,
    field: &'static str,
) -> Result<(), CallContextValidationError> {
    if let Some(text) = value {
        require_non_blank_text(text, field)?;
    }
    Ok(())
}

fn require_non_blank_text(
    value: &str,
    field: &'static str,
) -> Result<(), CallContextValidationError> {
    if !is_non_blank_text(value) {
        return Err(CallContextValidationError::InvalidClaimValue(field));
    }
    Ok(())
}

fn is_non_blank_text(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

fn validate_run(run: &RunCorrelation) -> Result<(), CallContextValidationError> {
    require_non_blank_text(&run.id, "tctx.run.id")?;
    require_non_blank_text(&run.step, "tctx.run.step")?;
    if run.attempt == 0 {
        return Err(CallContextValidationError::InvalidClaimValue(
            "tctx.run.attempt",
        ));
    }
    Ok(())
}

fn validate_schedule(schedule: &ScheduleContext) -> Result<(), CallContextValidationError> {
    if !is_rfc3339_utc(&schedule.occurrence) {
        return Err(CallContextValidationError::InvalidClaimValue(
            "tctx.schedule.occurrence",
        ));
    }
    Ok(())
}

impl ActingForContext {
    /// Validate the structural shape of an acting-for selection: a non-blank
    /// register free of control characters and a canonical lowercase party UUID.
    ///
    /// Passing this check does not verify that `register` is configured or
    /// reachable, or that the caller has a mandate for `party`.
    pub fn validate_structure(&self) -> Result<(), CallContextValidationError> {
        require_non_blank_text(&self.register, "tctx.actingFor.register")?;
        if !is_canonical_lowercase_uuid(&self.party) {
            return Err(CallContextValidationError::InvalidClaimValue(
                "tctx.actingFor.party",
            ));
        }
        Ok(())
    }
}

pub(super) fn is_canonical_lowercase_uuid(value: &str) -> bool {
    let mut encoded = [0_u8; uuid::fmt::Hyphenated::LENGTH];
    Uuid::parse_str(value).is_ok_and(|id| id.hyphenated().encode_lower(&mut encoded) == value)
}

fn is_rfc3339_utc(value: &str) -> bool {
    if !is_non_blank_text(value) {
        return false;
    }
    // Require uppercase 'T' separator and explicit UTC offset ('Z' or "+00:00");
    // reject "-00:00", which RFC 3339 defines as an unknown local offset rather than UTC.
    if value.as_bytes().get(10) != Some(&b'T') {
        return false;
    }
    if !(value.ends_with('Z') || value.ends_with("+00:00")) {
        return false;
    }
    DateTime::parse_from_rfc3339(value).is_ok_and(|instant| instant.offset().local_minus_utc() == 0)
}
