// SPDX-License-Identifier: Apache-2.0
//! Shared optional `callContext` audit representation for already-verified
//! call-context facts.
//!
//! This module owns the JSON audit shape and shared pseudonym derivation used
//! across Registry Stack products. It never parses raw wire tokens, verifies
//! signatures, or decides caller authorization.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AuditKeyHasher;

const CALL_CONTEXT_PRINCIPAL_CLASS: &str = "call-context-principal-v1";
const CALL_CONTEXT_CLIENT_CLASS: &str = "call-context-client-v1";
const CALL_CONTEXT_ACTING_FOR_CLASS: &str = "call-context-acting-for-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CallContextCallerKind {
    Person,
    Service,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CallContextVia {
    Page,
    Machine,
    Schedule,
    Webhook,
}

/// Verified function-call metadata recorded on function-backed call contexts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FunctionCallMeta<'a> {
    pub call_id: &'a str,
    pub function: &'a str,
    pub declaration_digest: &'a str,
}

/// Verified person identity inputs used to derive `principalPseudonym` when a
/// keyed [`AuditKeyHasher`] is supplied and record `signIn`.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CallContextPerson<'a> {
    pub sign_in_issuer: &'a str,
    pub subject: &'a str,
    pub sign_in: &'a str,
}

impl fmt::Debug for CallContextPerson<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallContextPerson")
            .field("sign_in_issuer", &"<redacted>")
            .field("subject", &"<redacted>")
            .field("sign_in", &self.sign_in)
            .finish()
    }
}

/// Verified acting-for party selection used to record `actingForRegister` in
/// clear and derive `actingForReference` over the `(register, party)` pair when
/// a keyed [`AuditKeyHasher`] is supplied.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CallContextActingFor<'a> {
    pub register: &'a str,
    pub party: &'a str,
}

impl fmt::Debug for CallContextActingFor<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallContextActingFor")
            .field("register", &self.register)
            .field("party", &"<redacted>")
            .finish()
    }
}

/// Independent role metadata recorded on client-admitted service calls
/// (`machine`, `schedule`, and queued `webhook`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServiceCallRoles<'a> {
    pub caller_role: Option<&'a str>,
    pub service_role: Option<&'a str>,
}

/// Verified run-correlation metadata recorded on scheduled and
/// queued-webhook call contexts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallContextRun<'a> {
    pub id: &'a str,
    pub step: &'a str,
    pub attempt: u32,
}

/// Validation or key-posture failure when constructing [`CallContextAudit`] or
/// deriving a call-context pseudonym. Every variant carries at most a fixed
/// field name, never an input value.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum CallContextAuditError {
    /// A required or present field is empty, blank, contains control
    /// characters, or fails canonical format validation.
    #[error("call context audit field `{0}` is invalid")]
    InvalidField(&'static str),
    /// A run attempt number is zero.
    #[error("call context audit field `runAttempt` must be at least 1")]
    InvalidRunAttempt,
    /// A keyed [`AuditKeyHasher`] is required to derive a call-context
    /// pseudonym; unkeyed digests are refused.
    #[error("call context audit pseudonyms require a keyed audit hasher")]
    UnkeyedHasher,
}

/// Derive the shared `callContext.principalPseudonym` from a verified
/// `(signInIssuer, sub)` pair using a keyed [`AuditKeyHasher`].
///
/// Unkeyed hashers are refused with [`CallContextAuditError::UnkeyedHasher`].
/// The sign-in kind and trust domain are excluded: one person signing in at one
/// issuer through two kinds produces the same pseudonym, while the same subject
/// text at two distinct issuers produces distinct pseudonyms.
pub fn derive_principal_pseudonym(
    hasher: &AuditKeyHasher,
    sign_in_issuer: &str,
    subject: &str,
) -> Result<String, CallContextAuditError> {
    let hasher = require_keyed_hasher(hasher)?;
    validate_principal(sign_in_issuer, subject)?;
    let canonical = Zeroizing::new(
        serde_json::to_string(&(sign_in_issuer, subject))
            .map_err(|_| CallContextAuditError::InvalidField("subject"))?,
    );
    hasher
        .audit_reference_hash(CALL_CONTEXT_PRINCIPAL_CLASS, "", &canonical)
        .map_err(|_| CallContextAuditError::InvalidField("subject"))
}

/// Derive the shared `callContext.clientPseudonym` from a verified service
/// subject (admitted client id or inline-webhook URN) using a keyed
/// [`AuditKeyHasher`].
///
/// Unkeyed hashers are refused with [`CallContextAuditError::UnkeyedHasher`].
pub fn derive_client_pseudonym(
    hasher: &AuditKeyHasher,
    client_id: &str,
) -> Result<String, CallContextAuditError> {
    let hasher = require_keyed_hasher(hasher)?;
    require_non_blank_text(client_id, "clientId")?;
    hasher
        .audit_reference_hash(CALL_CONTEXT_CLIENT_CLASS, "", client_id)
        .map_err(|_| CallContextAuditError::InvalidField("clientId"))
}

/// Derive the shared `callContext.actingForReference` from a verified
/// `(register, party)` pair using a keyed [`AuditKeyHasher`] under its own
/// class label, distinct from product-local party references.
///
/// Unkeyed hashers are refused with [`CallContextAuditError::UnkeyedHasher`].
/// `register` is the BReg audience holding the party and `party` is the
/// canonical lowercase UUID.
pub fn derive_acting_for_reference(
    hasher: &AuditKeyHasher,
    register: &str,
    party: &str,
) -> Result<String, CallContextAuditError> {
    let hasher = require_keyed_hasher(hasher)?;
    validate_acting_for(register, party)?;
    let canonical = Zeroizing::new(
        serde_json::to_string(&(register, party))
            .map_err(|_| CallContextAuditError::InvalidField("actingForParty"))?,
    );
    hasher
        .audit_reference_hash(CALL_CONTEXT_ACTING_FOR_CLASS, "", &canonical)
        .map_err(|_| CallContextAuditError::InvalidField("actingForParty"))
}

/// Optional `callContext` object recorded in product audit entries for
/// already-verified call-context facts.
///
/// Every entry carries `callerKind`, `via`, and `callId`. Absent optional
/// fields are omitted on serialization and default to absent on
/// deserialization, while unknown fields are refused. When built with a keyed
/// [`AuditKeyHasher`], identity-bearing values are stored only as keyed
/// references; when built with `None` or [`AuditKeyHasher::UnkeyedDevOnly`],
/// `principalPseudonym`, `clientPseudonym`, `actingForReference`, and
/// `actingForRegister` are omitted rather than unkeyed-hashed. Deserialization
/// leaves present pseudonym strings unconstrained so products that rewrite
/// them (such as key-versioned prefixes) round-trip through the same shape.
/// [`fmt::Debug`] redacts all pseudonym fields.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallContextAudit {
    caller_kind: CallContextCallerKind,
    via: CallContextVia,
    call_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    function: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    declaration_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    principal_pseudonym: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sign_in: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acting_for_register: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acting_for_reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_pseudonym: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    caller_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run_step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run_attempt: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    webhook_event_id: Option<String>,
}

impl CallContextAudit {
    /// A person calling on their own behalf. Role claims are for the
    /// receiving product and never become part of the journal.
    pub fn direct_person(
        hasher: Option<&AuditKeyHasher>,
        call_id: &str,
        person: CallContextPerson<'_>,
    ) -> Result<Self, CallContextAuditError> {
        let mut audit = Self::base(CallContextCallerKind::Person, CallContextVia::Page, call_id)?;
        audit.set_person(hasher, person)?;
        Ok(audit)
    }

    /// Direct page call with a chosen party (`callerKind: person`, `via: page`).
    ///
    /// Records `callId` alongside person and acting-for pair fields when a
    /// keyed [`AuditKeyHasher`] is supplied, omits `principalPseudonym`,
    /// `actingForRegister`, and `actingForReference` when keyless (`None` or
    /// [`AuditKeyHasher::UnkeyedDevOnly`]), and omits function-call and role
    /// fields (`function`, `declarationDigest`, `serviceRole`, `callerRole`).
    pub fn direct_page(
        hasher: Option<&AuditKeyHasher>,
        call_id: &str,
        person: CallContextPerson<'_>,
        acting_for: CallContextActingFor<'_>,
    ) -> Result<Self, CallContextAuditError> {
        let mut audit = Self::direct_person(hasher, call_id, person)?;
        audit.set_acting_for(hasher, acting_for)?;
        Ok(audit)
    }

    /// Direct page call of a person who has chosen no party
    /// (`callerKind: person`, `via: page`). Records what [`Self::direct_page`]
    /// records, without the acting-for pair.
    pub fn direct_page_without_party(
        hasher: Option<&AuditKeyHasher>,
        call_id: &str,
        person: CallContextPerson<'_>,
    ) -> Result<Self, CallContextAuditError> {
        let mut audit = Self::base(CallContextCallerKind::Person, CallContextVia::Page, call_id)?;
        audit.set_person(hasher, person)?;
        Ok(audit)
    }

    /// Function call initiated by a signed-in person (`asCaller` or `asService`).
    ///
    /// `acting_for` and `service_role` remain optional and are omitted when
    /// `None`; `service_role` is recorded only on `asService` swaps. When
    /// `hasher` is `None` or [`AuditKeyHasher::UnkeyedDevOnly`],
    /// `principalPseudonym`, `actingForRegister`, and `actingForReference` are
    /// omitted while input validation still runs.
    pub fn person_function(
        hasher: Option<&AuditKeyHasher>,
        call: FunctionCallMeta<'_>,
        person: CallContextPerson<'_>,
        acting_for: Option<CallContextActingFor<'_>>,
        service_role: Option<&str>,
    ) -> Result<Self, CallContextAuditError> {
        let mut audit =
            Self::function_base(CallContextCallerKind::Person, CallContextVia::Page, call)?;
        audit.set_person(hasher, person)?;
        if let Some(acting_for) = acting_for {
            audit.set_acting_for(hasher, acting_for)?;
        }
        audit.service_role = require_optional_non_blank_text(service_role, "serviceRole")?;
        Ok(audit)
    }

    /// Machine call to a function (`via: machine`), recording optional
    /// `callerRole` and `serviceRole` independently.
    pub fn machine(
        hasher: Option<&AuditKeyHasher>,
        call: FunctionCallMeta<'_>,
        client_id: &str,
        roles: ServiceCallRoles<'_>,
    ) -> Result<Self, CallContextAuditError> {
        let mut audit = Self::service_base(hasher, CallContextVia::Machine, call, client_id)?;
        audit.set_service_roles(roles)?;
        Ok(audit)
    }

    /// Scheduled round calling a function (`via: schedule`), recording optional
    /// `callerRole` and `serviceRole` independently and omitting
    /// `tctx.schedule.occurrence`.
    pub fn schedule(
        hasher: Option<&AuditKeyHasher>,
        call: FunctionCallMeta<'_>,
        client_id: &str,
        run: CallContextRun<'_>,
        roles: ServiceCallRoles<'_>,
    ) -> Result<Self, CallContextAuditError> {
        Self::service_with_run(
            hasher,
            CallContextVia::Schedule,
            call,
            client_id,
            run,
            roles,
        )
    }

    /// Queued webhook calling a function through a run
    /// (`via: webhook`), recording optional `callerRole` and `serviceRole`
    /// independently.
    pub fn queued_webhook(
        hasher: Option<&AuditKeyHasher>,
        call: FunctionCallMeta<'_>,
        client_id: &str,
        run: CallContextRun<'_>,
        webhook_event_id: &str,
        roles: ServiceCallRoles<'_>,
    ) -> Result<Self, CallContextAuditError> {
        let mut audit =
            Self::service_with_run(hasher, CallContextVia::Webhook, call, client_id, run, roles)?;
        require_non_blank_text(webhook_event_id, "webhookEventId")?;
        audit.webhook_event_id = Some(webhook_event_id.to_owned());
        Ok(audit)
    }

    /// Inline webhook calling a function directly without a run (`via: webhook`).
    ///
    /// Inline webhooks are not clients admitted under a role, so `callerRole`
    /// is never recorded; `service_role` is recorded when the swap is
    /// `asService`.
    pub fn inline_webhook(
        hasher: Option<&AuditKeyHasher>,
        call: FunctionCallMeta<'_>,
        client_id: &str,
        webhook_event_id: &str,
        service_role: Option<&str>,
    ) -> Result<Self, CallContextAuditError> {
        let mut audit = Self::service_base(hasher, CallContextVia::Webhook, call, client_id)?;
        require_non_blank_text(webhook_event_id, "webhookEventId")?;
        audit.webhook_event_id = Some(webhook_event_id.to_owned());
        audit.service_role = require_optional_non_blank_text(service_role, "serviceRole")?;
        Ok(audit)
    }

    /// Rewrite each present pseudonym field (`principalPseudonym`,
    /// `clientPseudonym`, and `actingForReference`) through `rewrite`, leaving
    /// absent pseudonym fields and all non-pseudonym fields unchanged.
    ///
    /// Absent pseudonym fields do not invoke `rewrite`. Returning an error
    /// aborts the rewrite and propagates the caller's error directly.
    pub fn try_map_pseudonyms<E, F>(mut self, mut rewrite: F) -> Result<Self, E>
    where
        F: FnMut(&str) -> Result<String, E>,
    {
        for field in [
            &mut self.principal_pseudonym,
            &mut self.client_pseudonym,
            &mut self.acting_for_reference,
        ] {
            if let Some(current) = field.as_deref() {
                *field = Some(rewrite(current)?);
            }
        }
        Ok(self)
    }

    fn base(
        caller_kind: CallContextCallerKind,
        via: CallContextVia,
        call_id: &str,
    ) -> Result<Self, CallContextAuditError> {
        require_non_blank_text(call_id, "callId")?;
        Ok(Self {
            caller_kind,
            via,
            call_id: call_id.to_owned(),
            function: None,
            declaration_digest: None,
            principal_pseudonym: None,
            sign_in: None,
            acting_for_register: None,
            acting_for_reference: None,
            service_role: None,
            client_pseudonym: None,
            caller_role: None,
            run_id: None,
            run_step: None,
            run_attempt: None,
            webhook_event_id: None,
        })
    }

    fn function_base(
        caller_kind: CallContextCallerKind,
        via: CallContextVia,
        call: FunctionCallMeta<'_>,
    ) -> Result<Self, CallContextAuditError> {
        let mut audit = Self::base(caller_kind, via, call.call_id)?;
        require_non_blank_text(call.function, "function")?;
        require_non_blank_text(call.declaration_digest, "declarationDigest")?;
        audit.function = Some(call.function.to_owned());
        audit.declaration_digest = Some(call.declaration_digest.to_owned());
        Ok(audit)
    }

    fn service_base(
        hasher: Option<&AuditKeyHasher>,
        via: CallContextVia,
        call: FunctionCallMeta<'_>,
        client_id: &str,
    ) -> Result<Self, CallContextAuditError> {
        let mut audit = Self::function_base(CallContextCallerKind::Service, via, call)?;
        match keyed_hasher(hasher) {
            Some(keyed) => {
                audit.client_pseudonym = Some(derive_client_pseudonym(keyed, client_id)?);
            }
            None => require_non_blank_text(client_id, "clientId")?,
        }
        Ok(audit)
    }

    fn service_with_run(
        hasher: Option<&AuditKeyHasher>,
        via: CallContextVia,
        call: FunctionCallMeta<'_>,
        client_id: &str,
        run: CallContextRun<'_>,
        roles: ServiceCallRoles<'_>,
    ) -> Result<Self, CallContextAuditError> {
        let mut audit = Self::service_base(hasher, via, call, client_id)?;
        audit.set_run(run)?;
        audit.set_service_roles(roles)?;
        Ok(audit)
    }

    fn set_person(
        &mut self,
        hasher: Option<&AuditKeyHasher>,
        person: CallContextPerson<'_>,
    ) -> Result<(), CallContextAuditError> {
        let principal_pseudonym = match keyed_hasher(hasher) {
            Some(keyed) => Some(derive_principal_pseudonym(
                keyed,
                person.sign_in_issuer,
                person.subject,
            )?),
            None => {
                validate_principal(person.sign_in_issuer, person.subject)?;
                None
            }
        };
        require_non_blank_text(person.sign_in, "signIn")?;
        self.principal_pseudonym = principal_pseudonym;
        self.sign_in = Some(person.sign_in.to_owned());
        Ok(())
    }

    fn set_acting_for(
        &mut self,
        hasher: Option<&AuditKeyHasher>,
        acting_for: CallContextActingFor<'_>,
    ) -> Result<(), CallContextAuditError> {
        match keyed_hasher(hasher) {
            Some(keyed) => {
                let reference =
                    derive_acting_for_reference(keyed, acting_for.register, acting_for.party)?;
                self.acting_for_register = Some(acting_for.register.to_owned());
                self.acting_for_reference = Some(reference);
            }
            None => validate_acting_for(acting_for.register, acting_for.party)?,
        }
        Ok(())
    }

    fn set_service_roles(
        &mut self,
        roles: ServiceCallRoles<'_>,
    ) -> Result<(), CallContextAuditError> {
        self.caller_role = require_optional_non_blank_text(roles.caller_role, "callerRole")?;
        self.service_role = require_optional_non_blank_text(roles.service_role, "serviceRole")?;
        Ok(())
    }

    fn set_run(&mut self, run: CallContextRun<'_>) -> Result<(), CallContextAuditError> {
        require_non_blank_text(run.id, "runId")?;
        require_non_blank_text(run.step, "runStep")?;
        if run.attempt == 0 {
            return Err(CallContextAuditError::InvalidRunAttempt);
        }
        self.run_id = Some(run.id.to_owned());
        self.run_step = Some(run.step.to_owned());
        self.run_attempt = Some(run.attempt);
        Ok(())
    }
}

impl fmt::Debug for CallContextAudit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallContextAudit")
            .field("caller_kind", &self.caller_kind)
            .field("via", &self.via)
            .field("call_id", &self.call_id)
            .field("function", &self.function)
            .field("declaration_digest", &self.declaration_digest)
            .field(
                "principal_pseudonym",
                &self.principal_pseudonym.as_ref().map(|_| "<redacted>"),
            )
            .field("sign_in", &self.sign_in)
            .field("acting_for_register", &self.acting_for_register)
            .field(
                "acting_for_reference",
                &self.acting_for_reference.as_ref().map(|_| "<redacted>"),
            )
            .field("service_role", &self.service_role)
            .field(
                "client_pseudonym",
                &self.client_pseudonym.as_ref().map(|_| "<redacted>"),
            )
            .field("caller_role", &self.caller_role)
            .field("run_id", &self.run_id)
            .field("run_step", &self.run_step)
            .field("run_attempt", &self.run_attempt)
            .field("webhook_event_id", &self.webhook_event_id)
            .finish()
    }
}

fn keyed_hasher(hasher: Option<&AuditKeyHasher>) -> Option<&AuditKeyHasher> {
    match hasher {
        Some(hasher @ AuditKeyHasher::Keyed(_)) => Some(hasher),
        Some(AuditKeyHasher::UnkeyedDevOnly) | None => None,
    }
}

fn require_keyed_hasher(hasher: &AuditKeyHasher) -> Result<&AuditKeyHasher, CallContextAuditError> {
    keyed_hasher(Some(hasher)).ok_or(CallContextAuditError::UnkeyedHasher)
}

fn validate_principal(sign_in_issuer: &str, subject: &str) -> Result<(), CallContextAuditError> {
    require_non_blank_text(sign_in_issuer, "signInIssuer")?;
    require_non_blank_text(subject, "subject")
}

fn validate_acting_for(register: &str, party: &str) -> Result<(), CallContextAuditError> {
    require_non_blank_text(register, "actingForRegister")?;
    if !is_canonical_lowercase_uuid(party) {
        return Err(CallContextAuditError::InvalidField("actingForParty"));
    }
    Ok(())
}

fn require_non_blank_text(value: &str, field: &'static str) -> Result<(), CallContextAuditError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(CallContextAuditError::InvalidField(field));
    }
    Ok(())
}

fn require_optional_non_blank_text(
    value: Option<&str>,
    field: &'static str,
) -> Result<Option<String>, CallContextAuditError> {
    match value {
        Some(text) => {
            require_non_blank_text(text, field)?;
            Ok(Some(text.to_owned()))
        }
        None => Ok(None),
    }
}

fn is_canonical_lowercase_uuid(value: &str) -> bool {
    let mut encoded = [0_u8; uuid::fmt::Hyphenated::LENGTH];
    Uuid::parse_str(value).is_ok_and(|id| id.hyphenated().encode_lower(&mut encoded) == value)
}

#[cfg(test)]
mod tests;
