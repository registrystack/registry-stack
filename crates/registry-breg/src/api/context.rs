// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use crate::audit::ReadPartyBasis;
use crate::contract::ActingForSource;
use crate::idempotency::PartyBinding;
use crate::problem::ProblemCode;
use crate::task_grant::TaskGrantBinding;
use registry_platform_oidc::call_context::VerifiedCallContext;
use registry_platform_oidc::{ActorKind, GrantClaims};
use serde_json::Value;

const MAX_STRING_SET_VALUES: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifiedContextError {
    EmptyClaimName,
    InvalidDirectValue,
    TooManyClaimValues,
    DuplicateClaimValue,
}

/// A claim value accepted only after the configured OIDC verifier has
/// authenticated the token. Request headers and query parameters must never be
/// converted into this type.
#[derive(Clone, Eq, PartialEq)]
pub enum VerifiedClaimValue {
    DirectString(String),
    DirectStringSet(BTreeSet<String>),
}

impl VerifiedClaimValue {
    pub fn direct_string(value: impl Into<String>) -> Result<Self, VerifiedContextError> {
        Ok(Self::DirectString(validate_value(value.into())?))
    }

    pub fn direct_string_set<I, S>(values: I) -> Result<Self, VerifiedContextError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut result = BTreeSet::new();
        for value in values {
            if result.len() >= MAX_STRING_SET_VALUES {
                return Err(VerifiedContextError::TooManyClaimValues);
            }
            if !result.insert(validate_value(value.into())?) {
                return Err(VerifiedContextError::DuplicateClaimValue);
            }
        }
        if result.is_empty() {
            return Err(VerifiedContextError::InvalidDirectValue);
        }
        Ok(Self::DirectStringSet(result))
    }

    pub(crate) fn values(&self) -> BTreeSet<String> {
        match self {
            Self::DirectString(value) => BTreeSet::from([value.clone()]),
            Self::DirectStringSet(values) => values.clone(),
        }
    }
}

impl fmt::Debug for VerifiedClaimValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<verified claim redacted>")
    }
}

/// Authority material extracted from one already-verified access token.
///
/// The constructor deliberately requires the configured principal claim name
/// and its direct string value. It does not inspect `sub`, `client_id`, `azp`,
/// or any other fallback claim.
#[derive(Clone, Eq, PartialEq)]
pub struct VerifiedRequestClaims {
    principal_claim: Option<String>,
    principal: Option<String>,
    scopes: BTreeSet<String>,
    purpose: Option<String>,
    direct_claims: BTreeMap<String, VerifiedClaimValue>,
    actor_kind: Option<ActorKind>,
    requester_client: Option<String>,
    actor_subject: Option<String>,
    grant: Option<GrantClaims>,
    grant_subjects: BTreeMap<String, Value>,
    human_identity: Option<registry_review_client::HumanIdentity>,
    recipients: BTreeSet<String>,
    scope_declaration: Option<ScopeDeclaration>,
    caller_issuer: Option<String>,
    reachable_profiles: Option<BTreeSet<String>>,
    /// Attribution for this request only. Authority comes from the bearer.
    call_context: Option<Arc<VerifiedCallContext>>,
}

/// Where a scope refusal records the values the operator declared: the name of
/// the claim that carries scopes, and the request's slot for the recording
/// layer. Both come from configuration and the request, never from the token.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ScopeDeclaration {
    scope_claim: Arc<str>,
    slot: crate::correlation::DeclaredScopeSlot,
}

fn extract_claims(parts: &axum::http::request::Parts) -> Option<VerifiedRequestClaims> {
    parts
        .extensions
        .get::<crate::auth::VerifiedBearer>()
        .map(|verified| verified.claims().clone())
        .or_else(|| parts.extensions.get::<VerifiedRequestClaims>().cloned())
}

/// The verified claims of an authenticated caller, as a handler extractor.
///
/// A request that reaches a handler without verified claims is refused as
/// unauthenticated, so a route served without the authentication layer fails
/// closed instead of treating the caller as someone with no authority.
pub(crate) struct Authenticated(pub(crate) VerifiedRequestClaims);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Authenticated {
    type Rejection = axum::response::Response;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        extract_claims(parts).map(Self).ok_or_else(|| {
            crate::auth::authentication_refused(registry_platform_authcommon::RefusalNote::new(
                registry_platform_authcommon::FailedCheck::CredentialMissing,
            ))
        })
    }
}

impl<S: Send + Sync> axum::extract::OptionalFromRequestParts<S> for Authenticated {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(extract_claims(parts).map(Self))
    }
}

/// One verified HTTP bearer token, as a handler extractor for routes that
/// require verified bearer metadata (such as the authenticating issuer rule's
/// accepted audience) in addition to the mapped claims.
///
/// A request without a verified bearer is refused as unauthenticated, even
/// when bare [`VerifiedRequestClaims`] was injected on the low-level test
/// router.
pub(crate) struct AuthenticatedBearer(pub(crate) crate::auth::VerifiedBearer);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for AuthenticatedBearer {
    type Rejection = axum::response::Response;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<crate::auth::VerifiedBearer>()
            .cloned()
            .map(Self)
            .ok_or_else(|| {
                crate::auth::authentication_refused(registry_platform_authcommon::RefusalNote::new(
                    registry_platform_authcommon::FailedCheck::CredentialMissing,
                ))
            })
    }
}

impl VerifiedRequestClaims {
    /// Bind the claims to the request's recording slot, so a scope refusal can
    /// name the configured scope claim.
    #[must_use]
    pub(crate) fn with_scope_declaration(
        mut self,
        scope_claim: &str,
        slot: crate::correlation::DeclaredScopeSlot,
    ) -> Self {
        self.scope_declaration = Some(ScopeDeclaration {
            scope_claim: scope_claim.into(),
            slot,
        });
        self
    }

    /// Record, for the operator's refusal line, the scope the operation needs
    /// and the access profile that was applied. Both are declared by the
    /// package, never read from the token. The first required scope the token
    /// lacks is the one named.
    pub(crate) fn declare_scope_refusal<'a>(
        &self,
        required_scopes: impl IntoIterator<Item = &'a String>,
        access_profile: Option<&str>,
    ) {
        let Some(declaration) = &self.scope_declaration else {
            return;
        };
        let mut declared =
            registry_platform_authcommon::DeclaredScope::new(&*declaration.scope_claim);
        if let Some(scope) = required_scopes
            .into_iter()
            .find(|scope| !self.has_scope(scope))
        {
            declared = declared.with_required_scope(scope);
        }
        if let Some(profile) = access_profile {
            declared = declared.with_access_profile(profile);
        }
        declaration.slot.set(declared);
    }

    /// Clear any provisional scope refusal left by probing non-matching
    /// candidate access profiles.
    pub(crate) fn clear_declared_scope(&self) {
        if let Some(declaration) = &self.scope_declaration {
            declaration.slot.clear();
        }
    }

    pub fn authenticated(
        principal_claim: impl Into<String>,
        principal: impl Into<String>,
        scopes: BTreeSet<String>,
        purpose: Option<String>,
        direct_claims: BTreeMap<String, VerifiedClaimValue>,
    ) -> Result<Self, VerifiedContextError> {
        let principal_claim = validate_claim_name(principal_claim.into())?;
        let principal = validate_value(principal.into())?;
        if principal.trim().is_empty() {
            return Err(VerifiedContextError::InvalidDirectValue);
        }
        let purpose = purpose.map(validate_value).transpose()?;
        for name in direct_claims.keys() {
            validate_claim_name(name.clone())?;
        }
        Ok(Self {
            principal_claim: Some(principal_claim),
            principal: Some(principal),
            scopes,
            purpose,
            direct_claims,
            actor_kind: None,
            requester_client: None,
            actor_subject: None,
            grant: None,
            grant_subjects: BTreeMap::new(),
            human_identity: None,
            recipients: BTreeSet::new(),
            scope_declaration: None,
            caller_issuer: None,
            reachable_profiles: None,
            call_context: None,
        })
    }

    /// The same verified claims for another request purpose. The
    /// authenticator takes a task-grant request's purpose from its grant, so
    /// only a test can build a grant whose purpose is not the request's, to
    /// prove each route still refuses one.
    #[cfg(test)]
    pub(crate) fn with_purpose_for_test(mut self, purpose: &str) -> Self {
        self.purpose = Some(purpose.to_owned());
        self
    }

    pub(crate) fn with_call_context(mut self, context: VerifiedCallContext) -> Self {
        self.call_context = Some(Arc::new(context));
        self
    }

    pub(crate) fn call_context(&self) -> Option<&Arc<VerifiedCallContext>> {
        self.call_context.as_ref()
    }

    pub(crate) fn party_basis(&self, party: Option<uuid::Uuid>) -> Option<ReadPartyBasis> {
        party
            .map(|_| crate::audit::DirectPartyBasis::from_call(self.call_context.as_deref()))
            .map(ReadPartyBasis::Direct)
    }

    /// Restrict profile reachability to those named on the verifying issuer
    /// entry. `None` imposes no issuer-specific restriction.
    #[must_use]
    pub(crate) fn with_reachable_profiles(mut self, profiles: Option<BTreeSet<String>>) -> Self {
        self.reachable_profiles = profiles;
        self
    }

    /// True when the verifying issuer entry may reach `profile_id`.
    #[must_use]
    pub(crate) fn reaches_profile(&self, profile_id: &str) -> bool {
        self.reachable_profiles
            .as_ref()
            .is_none_or(|profiles| profiles.contains(profile_id))
    }

    /// Name the issuer the caller is recorded under: the issuer of the entry
    /// that verified the token, where the registry has more than one issuer
    /// entry. A caller's idempotency keys, proposals, ingestion runs and audit
    /// pseudonyms are recorded under it, so one subject verified by two
    /// issuers is two callers. With one entry a caller names none and is
    /// recorded under the registry's own issuer, which is that entry's.
    pub fn with_caller_issuer(
        mut self,
        issuer: impl Into<String>,
    ) -> Result<Self, VerifiedContextError> {
        let issuer = validate_value(issuer.into())?;
        if crate::idempotency::is_reserved_issuer(&issuer) {
            return Err(VerifiedContextError::InvalidDirectValue);
        }
        self.caller_issuer = Some(issuer);
        Ok(self)
    }

    pub(crate) fn caller_issuer(&self) -> Option<&str> {
        self.caller_issuer.as_deref()
    }

    /// Construct authenticated authority material with an explicitly verified
    /// actor kind. Production callers receive this value from bearer admission;
    /// offline access previews may construct the same bounded context directly.
    pub fn authenticated_with_actor_kind(
        principal_claim: impl Into<String>,
        principal: impl Into<String>,
        scopes: BTreeSet<String>,
        purpose: Option<String>,
        direct_claims: BTreeMap<String, VerifiedClaimValue>,
        actor_kind: ActorKind,
    ) -> Result<Self, VerifiedContextError> {
        let mut claims =
            Self::authenticated(principal_claim, principal, scopes, purpose, direct_claims)?;
        claims.actor_kind = Some(actor_kind);
        Ok(claims)
    }

    pub(crate) fn with_contextual_authority(
        mut self,
        actor_kind: Option<ActorKind>,
        requester_client: Option<String>,
        actor_subject: Option<String>,
        grant: Option<GrantClaims>,
        grant_subjects: BTreeMap<String, Value>,
    ) -> Result<Self, VerifiedContextError> {
        self.actor_kind = actor_kind;
        self.requester_client = requester_client.map(validate_value).transpose()?;
        self.actor_subject = actor_subject.map(validate_value).transpose()?;
        self.grant = grant;
        self.grant_subjects = grant_subjects;
        Ok(self)
    }

    pub(crate) fn with_human_identity(
        mut self,
        identity: Option<registry_review_client::HumanIdentity>,
    ) -> Result<Self, VerifiedContextError> {
        self.human_identity = identity;
        Ok(self)
    }

    /// Fill the reserved consent claims from the verified client's recipient
    /// set and the compiled feed decision sets. Any same-named value already
    /// present is discarded first: no token supplies a reserved claim. An
    /// empty recipient set leaves `registry:recipients` absent, so a feed
    /// boundary on it refuses the request.
    pub(crate) fn with_consent_claims(
        mut self,
        recipients: BTreeSet<String>,
        decisions: &BTreeMap<String, BTreeSet<String>>,
    ) -> Result<Self, VerifiedContextError> {
        self.direct_claims
            .retain(|name, _| !crate::consent::is_reserved_claim(name));
        if !recipients.is_empty() {
            self.direct_claims.insert(
                crate::consent::RECIPIENTS_CLAIM.to_owned(),
                VerifiedClaimValue::direct_string_set(recipients.iter().cloned())?,
            );
        }
        for (entity, values) in decisions {
            self.direct_claims.insert(
                crate::consent::decisions_claim(entity),
                VerifiedClaimValue::direct_string_set(values.iter().cloned())?,
            );
        }
        self.recipients = recipients;
        Ok(self)
    }

    /// The consent recipients the verified client acts for: its organization
    /// and every group containing it. Empty for an unmapped client.
    pub(crate) fn recipients(&self) -> &BTreeSet<String> {
        &self.recipients
    }

    pub(crate) fn principal_claim(&self) -> Option<&str> {
        self.principal_claim.as_deref()
    }

    pub(crate) fn principal(&self) -> Option<&str> {
        self.principal.as_deref()
    }

    #[cfg(test)]
    pub(super) fn with_raw_principal_for_test(mut self, principal: Option<String>) -> Self {
        self.principal = principal;
        self
    }

    pub(crate) fn has_scope(&self, scope: &str) -> bool {
        self.scopes.contains(scope)
    }

    pub(crate) fn purpose(&self) -> Option<&str> {
        self.purpose.as_deref()
    }

    pub(crate) fn direct_claim(&self, name: &str) -> Option<&VerifiedClaimValue> {
        self.direct_claims.get(name)
    }

    pub(crate) fn actor_kind(&self) -> Option<ActorKind> {
        self.actor_kind
    }
    pub(crate) fn requester_client(&self) -> Option<&str> {
        self.requester_client.as_deref()
    }
    pub(crate) fn actor_subject(&self) -> Option<&str> {
        self.actor_subject.as_deref()
    }
    pub(crate) fn grant(&self) -> Option<&GrantClaims> {
        self.grant.as_ref()
    }
    pub(crate) fn grant_subjects(&self) -> &BTreeMap<String, Value> {
        &self.grant_subjects
    }
    pub(crate) fn human_identity(&self) -> Option<&registry_review_client::HumanIdentity> {
        self.human_identity.as_ref()
    }
}

impl fmt::Debug for VerifiedRequestClaims {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedRequestClaims")
            .field("principal_claim", &self.principal_claim)
            .field("principal", &self.principal.as_ref().map(|_| "<redacted>"))
            .field("scope_count", &self.scopes.len())
            .field("purpose", &self.purpose.as_ref().map(|_| "<redacted>"))
            .field("direct_claims", &self.direct_claims.keys())
            .field("actor_kind", &self.actor_kind)
            .field(
                "requester_client",
                &self.requester_client.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "actor_subject",
                &self.actor_subject.as_ref().map(|_| "<redacted>"),
            )
            .field("task_grant", &self.grant.as_ref().map(|_| "<redacted>"))
            .field("recipient_count", &self.recipients.len())
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RowBoundaryOperator {
    Equals,
    In,
}

#[derive(Clone, Eq, PartialEq)]
pub struct VerifiedRowBoundary {
    field: String,
    operator: RowBoundaryOperator,
    values: BTreeSet<String>,
}

impl VerifiedRowBoundary {
    pub(super) fn new(
        field: String,
        operator: RowBoundaryOperator,
        values: BTreeSet<String>,
    ) -> Self {
        Self {
            field,
            operator,
            values,
        }
    }

    #[cfg(test)]
    pub(crate) fn equals_for_test(field: &str, value: &str) -> Self {
        Self::new(
            field.to_owned(),
            RowBoundaryOperator::Equals,
            BTreeSet::from([value.to_owned()]),
        )
    }

    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    #[must_use]
    pub fn operator(&self) -> &RowBoundaryOperator {
        &self.operator
    }

    #[must_use]
    pub fn values(&self) -> &BTreeSet<String> {
        &self.values
    }
}

impl fmt::Debug for VerifiedRowBoundary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedRowBoundary")
            .field("field", &self.field)
            .field("operator", &self.operator)
            .field("values", &"<redacted>")
            .finish()
    }
}

/// Why the access headers of a request were refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AccessBindingRefusal {
    /// The forwarded requester or purpose headers are not admitted.
    Attribution,
    /// The profile requires a valid `Registry-Access-Reason` header.
    ReasonRequired,
}

#[derive(Clone, Eq, PartialEq)]
pub struct AuthorizedRequestContext {
    principal: Option<String>,
    purpose: Option<String>,
    requester_client: Option<String>,
    forwarded_access_attribution: Option<crate::subject_access_log::ForwardedAccessAttribution>,
    requires_access_reason: bool,
    access_reason: Option<String>,
    selected_profile: String,
    row_boundaries: Vec<VerifiedRowBoundary>,
    task_grant: Option<TaskGrantBinding>,
    audit_context: Option<crate::audit::RequestAuditContext>,
    human_identity: Option<registry_review_client::HumanIdentity>,
    recipients: BTreeSet<String>,
    caller_issuer: Option<String>,
    /// The caller's context on each Record type a direct write may reference.
    reference_contexts: Vec<(String, AuthorizedRequestContext)>,
    /// Proof for the target grants. The reason text is retained only when the
    /// written type's own grant calls for it.
    reference_reason_validated: bool,
    acting_for: Option<PartyBinding>,
}

impl AuthorizedRequestContext {
    pub(crate) fn with_reference_context(
        mut self,
        entity_id: &str,
        context: AuthorizedRequestContext,
    ) -> Self {
        self.reference_contexts
            .push((entity_id.to_owned(), context));
        self
    }

    /// A target whose reason requirement was not met has no usable context.
    /// This also covers operations such as Import that do not bind the header.
    pub(crate) fn reference_contexts(
        &self,
    ) -> impl Iterator<Item = &(String, AuthorizedRequestContext)> {
        self.reference_contexts.iter().filter(|(_, reference)| {
            !reference.requires_access_reason || self.reference_reason_validated
        })
    }

    pub(crate) fn new(
        principal: Option<String>,
        purpose: Option<String>,
        selected_profile: String,
        row_boundaries: Vec<VerifiedRowBoundary>,
    ) -> Self {
        Self {
            principal,
            purpose,
            requester_client: None,
            forwarded_access_attribution: None,
            requires_access_reason: false,
            access_reason: None,
            selected_profile,
            row_boundaries,
            task_grant: None,
            audit_context: None,
            human_identity: None,
            recipients: BTreeSet::new(),
            caller_issuer: None,
            reference_contexts: Vec::new(),
            reference_reason_validated: false,
            acting_for: None,
        }
    }

    pub(crate) fn with_acting_for(mut self, acting_for: Option<uuid::Uuid>) -> Self {
        self.acting_for = acting_for.map(PartyBinding::direct);
        if let Some(context) = &mut self.audit_context {
            context.stated = None;
        }
        self
    }

    pub(super) fn bind_record_party(
        &mut self,
        binding: Option<PartyBinding>,
        source: Option<&ActingForSource>,
    ) -> Result<(), ProblemCode> {
        self.acting_for = bind_grant_party(binding, source, self.audit_context.as_mut())?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn bind_record_party_for_test(
        &mut self,
        binding: Option<PartyBinding>,
        source: Option<&crate::contract::ActingForSource>,
    ) -> Result<(), crate::problem::ProblemCode> {
        self.bind_record_party(binding, source)
    }

    pub(crate) fn party_binding(&self) -> Option<&PartyBinding> {
        self.acting_for.as_ref()
    }

    #[must_use]
    pub fn acting_for(&self) -> Option<uuid::Uuid> {
        self.party_binding().map(|binding| binding.party)
    }

    pub(crate) fn party_basis(&self) -> Option<crate::audit::DirectPartyBasis> {
        self.party_binding()
            .filter(|binding| binding.stated_actor().is_none())
            .map(|_| crate::audit::DirectPartyBasis::from_context(self.audit_context()))
    }

    pub(super) fn read_party_basis(&self) -> Option<ReadPartyBasis> {
        self.party_basis().map(ReadPartyBasis::Direct).or_else(|| {
            self.audit_context()?
                .stated
                .clone()
                .map(ReadPartyBasis::Stated)
        })
    }

    /// Carry the verified client's consent recipient set into the session
    /// context every consent probe reads.
    pub(crate) fn with_recipients(mut self, claims: &VerifiedRequestClaims) -> Self {
        self.recipients = claims.recipients().clone();
        self
    }

    pub(crate) fn recipients(&self) -> &BTreeSet<String> {
        &self.recipients
    }

    pub(crate) fn with_audit_context(mut self, claims: &VerifiedRequestClaims) -> Self {
        self.audit_context = crate::audit::RequestAuditContext::from_claims(claims);
        self.human_identity = claims.human_identity().cloned();
        self.requester_client = claims.requester_client().map(str::to_owned);
        self.caller_issuer = claims.caller_issuer().map(str::to_owned);
        self
    }

    /// The issuer the caller is recorded under, absent where the registry
    /// has one issuer entry and for a context no token produced.
    pub fn caller_issuer(&self) -> Option<&str> {
        self.caller_issuer.as_deref()
    }

    pub(crate) fn requester_client(&self) -> Option<&str> {
        self.requester_client.as_deref()
    }

    pub(crate) fn forwarded_access_attribution(
        &self,
    ) -> Option<&crate::subject_access_log::ForwardedAccessAttribution> {
        self.forwarded_access_attribution.as_ref()
    }

    /// Mark the selected profile as one that requires a `Registry-Access-Reason`
    /// header on every request.
    pub(crate) fn with_access_reason_requirement(mut self, required: bool) -> Self {
        self.requires_access_reason = required;
        self
    }

    /// The caller's validated reason, present only under a profile that requires one.
    pub(crate) fn access_reason(&self) -> Option<&str> {
        self.access_reason.as_deref()
    }

    /// Validate the request's access headers once, at profile admission and
    /// before any record is touched.
    pub(crate) fn bind_access_attribution(
        &mut self,
        entity: &crate::model::CompiledEntity,
        headers: &axum::http::HeaderMap,
    ) -> Result<(), AccessBindingRefusal> {
        self.forwarded_access_attribution =
            crate::subject_access_log::forwarded_attribution(entity, self, headers)
                .map_err(|()| AccessBindingRefusal::Attribution)?;
        self.bind_access_reason(headers)
    }

    /// Bind the reason to the route grant and any reference-target grants.
    /// A refusal by the route grant is a request error. A refusal by a target
    /// grant leaves that type unavailable if the write tries to reference it.
    pub(crate) fn bind_access_reason(
        &mut self,
        headers: &axum::http::HeaderMap,
    ) -> Result<(), AccessBindingRefusal> {
        self.access_reason = self.validate_access_reason(headers)?;
        Ok(())
    }

    /// Validate the reason and admit eligible target contexts. Return reason
    /// text only for a route grant that requires it, so callers without
    /// subject access logging can discard it before reaching storage.
    pub(crate) fn validate_access_reason(
        &mut self,
        headers: &axum::http::HeaderMap,
    ) -> Result<Option<String>, AccessBindingRefusal> {
        let target_requires_reason = self
            .reference_contexts
            .iter()
            .any(|(_, reference)| reference.requires_access_reason);
        if self.requires_access_reason || target_requires_reason {
            let reason = crate::subject_access_log::access_reason(headers);
            self.reference_reason_validated = reason.is_ok();
            if self.requires_access_reason {
                return reason
                    .map(Some)
                    .map_err(|()| AccessBindingRefusal::ReasonRequired);
            }
        }
        Ok(None)
    }
    pub(crate) fn audit_context(&self) -> Option<&crate::audit::RequestAuditContext> {
        self.audit_context.as_ref()
    }
    pub(crate) fn human_identity(&self) -> Option<&registry_review_client::HumanIdentity> {
        self.human_identity.as_ref()
    }

    pub(crate) fn with_task_grant(mut self, grant: Option<TaskGrantBinding>) -> Self {
        self.task_grant = grant;
        self
    }

    pub fn task_grant(&self) -> Option<&TaskGrantBinding> {
        self.task_grant.as_ref()
    }

    #[must_use]
    pub fn principal(&self) -> Option<&str> {
        self.principal.as_deref()
    }

    #[must_use]
    pub fn purpose(&self) -> Option<&str> {
        self.purpose.as_deref()
    }

    #[must_use]
    pub fn selected_profile(&self) -> &str {
        &self.selected_profile
    }

    #[must_use]
    pub fn row_boundaries(&self) -> &[VerifiedRowBoundary] {
        &self.row_boundaries
    }
}

impl fmt::Debug for AuthorizedRequestContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizedRequestContext")
            .field("principal", &self.principal.as_ref().map(|_| "<redacted>"))
            .field("purpose", &self.purpose.as_ref().map(|_| "<redacted>"))
            .field("selected_profile", &self.selected_profile)
            .field("row_boundaries", &self.row_boundaries)
            .field(
                "task_grant",
                &self.task_grant.as_ref().map(|_| "<redacted>"),
            )
            .field("recipient_count", &self.recipients.len())
            .field(
                "acting_for",
                &self.acting_for.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Only the selected Record or Action grant can supply the statement's audit
/// label. The service remains the principal for every other claim check.
fn bind_grant_party(
    binding: Option<PartyBinding>,
    source: Option<&ActingForSource>,
    audit: Option<&mut crate::audit::RequestAuditContext>,
) -> Result<Option<PartyBinding>, ProblemCode> {
    match (
        source,
        binding.as_ref().and_then(PartyBinding::stated_actor),
    ) {
        (Some(source), Some(actor)) => {
            let context = audit.ok_or(ProblemCode::RequestActingForStatementNotAccepted)?;
            context.stated = Some(Box::new(crate::audit::StatedAttribution {
                actor: actor.to_owned(),
                source_label: Some(source.source_label.clone()),
            }));
        }
        (Some(_), None) => return Err(ProblemCode::RequestActingForStatementRequired),
        (None, Some(_)) => return Err(ProblemCode::RequestActingForStatementNotAccepted),
        (None, None) => {
            if let Some(context) = audit {
                context.stated = None;
            }
        }
    }
    Ok(binding)
}

/// Authority for one named immediate action, resolved from verified claims.
///
/// This context is independent of an entity's ordinary CRUD profile. Target
/// boundaries apply only within the selected action's compiled effect ceiling.
#[derive(Clone, Eq, PartialEq)]
pub struct AuthorizedActionContext {
    action_id: String,
    principal: String,
    purpose: Option<String>,
    selected_profile: String,
    target_authority: BTreeMap<String, Vec<VerifiedRowBoundary>>,
    target_memberships: BTreeMap<String, Vec<crate::model::CompiledMembershipBoundary>>,
    result_effects: BTreeSet<String>,
    audit_context: Option<crate::audit::RequestAuditContext>,
    task_grant: Option<TaskGrantBinding>,
    human_identity: Option<registry_review_client::HumanIdentity>,
    caller_issuer: Option<String>,
    acting_for: Option<PartyBinding>,
    write_attribution: Option<crate::subject_access_log::WriteAttribution>,
}

impl AuthorizedActionContext {
    pub(crate) fn new(
        action_id: String,
        principal: String,
        purpose: Option<String>,
        selected_profile: String,
        target_authority: BTreeMap<String, Vec<VerifiedRowBoundary>>,
        result_effects: BTreeSet<String>,
    ) -> Self {
        Self {
            action_id,
            principal,
            purpose,
            selected_profile,
            target_authority,
            target_memberships: BTreeMap::new(),
            result_effects,
            audit_context: None,
            task_grant: None,
            human_identity: None,
            caller_issuer: None,
            acting_for: None,
            write_attribution: None,
        }
    }

    pub(crate) fn human_identity(&self) -> Option<&registry_review_client::HumanIdentity> {
        self.human_identity.as_ref()
    }
    pub(crate) fn bind_write_attribution(
        &mut self,
        attribution: crate::subject_access_log::WriteAttribution,
    ) {
        self.write_attribution = Some(attribution);
    }

    pub(crate) fn write_attribution(&self) -> Option<&crate::subject_access_log::WriteAttribution> {
        self.write_attribution.as_ref()
    }

    pub(crate) fn bind_action_party(
        &mut self,
        binding: Option<PartyBinding>,
        source: Option<&ActingForSource>,
    ) -> Result<(), ProblemCode> {
        self.acting_for = bind_grant_party(binding, source, self.audit_context.as_mut())?;
        Ok(())
    }

    pub(crate) fn party_binding(&self) -> Option<&PartyBinding> {
        self.acting_for.as_ref()
    }

    #[must_use]
    pub fn acting_for(&self) -> Option<uuid::Uuid> {
        self.party_binding().map(|binding| binding.party)
    }

    pub(crate) fn with_target_memberships(
        mut self,
        memberships: BTreeMap<String, Vec<crate::model::CompiledMembershipBoundary>>,
    ) -> Self {
        self.target_memberships = memberships;
        self
    }

    pub(crate) fn target_memberships(
        &self,
    ) -> &BTreeMap<String, Vec<crate::model::CompiledMembershipBoundary>> {
        &self.target_memberships
    }

    pub(crate) fn with_audit_context(mut self, claims: &VerifiedRequestClaims) -> Self {
        self.audit_context = crate::audit::RequestAuditContext::from_claims(claims);
        self.human_identity = claims.human_identity().cloned();
        self.caller_issuer = claims.caller_issuer().map(str::to_owned);
        self
    }

    /// The issuer the caller is recorded under, absent where the registry
    /// has one issuer entry and for a context no token produced.
    pub fn caller_issuer(&self) -> Option<&str> {
        self.caller_issuer.as_deref()
    }
    pub(crate) fn audit_context(&self) -> Option<&crate::audit::RequestAuditContext> {
        self.audit_context.as_ref()
    }

    pub(crate) fn with_task_grant(mut self, grant: Option<TaskGrantBinding>) -> Self {
        self.task_grant = grant;
        self
    }

    pub(crate) fn task_grant(&self) -> Option<&TaskGrantBinding> {
        self.task_grant.as_ref()
    }

    #[must_use]
    pub fn action_id(&self) -> &str {
        &self.action_id
    }

    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }

    #[must_use]
    pub fn purpose(&self) -> Option<&str> {
        self.purpose.as_deref()
    }

    #[must_use]
    pub fn selected_profile(&self) -> &str {
        &self.selected_profile
    }

    #[must_use]
    pub fn target_authority(&self) -> &BTreeMap<String, Vec<VerifiedRowBoundary>> {
        &self.target_authority
    }

    #[must_use]
    pub fn result_effects(&self) -> &BTreeSet<String> {
        &self.result_effects
    }
}

impl fmt::Debug for AuthorizedActionContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizedActionContext")
            .field("action_id", &self.action_id)
            .field("principal", &"<redacted>")
            .field("purpose", &self.purpose.as_ref().map(|_| "<redacted>"))
            .field("selected_profile", &self.selected_profile)
            .field("target_authority", &self.target_authority)
            .field("result_effects", &self.result_effects)
            .field(
                "acting_for",
                &self.acting_for.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

fn validate_claim_name(value: String) -> Result<String, VerifiedContextError> {
    if value.is_empty() || value.len() > 128 || !value.is_ascii() {
        return Err(VerifiedContextError::EmptyClaimName);
    }
    Ok(value)
}

fn validate_value(value: String) -> Result<String, VerifiedContextError> {
    if !crate::data::valid_authority_value(&value) {
        return Err(VerifiedContextError::InvalidDirectValue);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_direct_record_binding_cannot_inherit_a_statement() {
        use crate::audit::{DirectPartyBasis, RequestAuditContext};
        use crate::contract::ActingForSource;
        use crate::problem::ProblemCode;

        let party = uuid::Uuid::from_u128(42);
        let binding = Some(PartyBinding::stated(party, "actor"));
        let source = ActingForSource {
            source_label: "directory".into(),
        };
        let mut context = AuthorizedRequestContext::new(
            Some("service".into()),
            None,
            "writer".into(),
            Vec::new(),
        );
        assert_eq!(
            context.bind_record_party(binding.clone(), Some(&source)),
            Err(ProblemCode::RequestActingForStatementNotAccepted)
        );
        assert!(context.party_binding().is_none());
        context.audit_context = Some(RequestAuditContext::client_only("client"));
        assert_eq!(
            context.bind_record_party(binding.clone(), None),
            Err(ProblemCode::RequestActingForStatementNotAccepted)
        );
        assert!(context.party_binding().is_none());
        context.bind_record_party(binding, Some(&source)).unwrap();
        let mut direct = context.clone();
        direct
            .bind_record_party(Some(PartyBinding::direct(party)), None)
            .unwrap();
        for direct in [direct, context.with_acting_for(Some(party))] {
            assert!(direct.party_binding() == Some(&PartyBinding::direct(party)));
            assert!(direct.audit_context().unwrap().stated.is_none());
            assert!(matches!(
                direct.party_basis(),
                Some(DirectPartyBasis::OwnToken)
            ));
        }
    }

    #[test]
    fn a_reference_context_requires_its_own_access_reason() {
        use crate::subject_access_log::ACCESS_REASON_HEADER;
        use axum::http::{HeaderMap, HeaderValue};

        let context = || {
            AuthorizedRequestContext::new(
                Some("caller".to_owned()),
                None,
                "writer".to_owned(),
                Vec::new(),
            )
        };
        let mut write = context()
            .with_reference_context("open-target", context())
            .with_reference_context(
                "reason-target",
                context().with_access_reason_requirement(true),
            );
        let reached = |context: &AuthorizedRequestContext| {
            context
                .reference_contexts()
                .map(|(target, _)| target.clone())
                .collect::<Vec<_>>()
        };

        // Import carries the admitted context without binding access reasons.
        assert_eq!(reached(&write), ["open-target"]);

        let mut headers = HeaderMap::new();
        write.bind_access_reason(&headers).unwrap();
        assert_eq!(reached(&write), ["open-target"]);
        headers.insert(ACCESS_REASON_HEADER, HeaderValue::from_static("bad!"));
        write.bind_access_reason(&headers).unwrap();
        assert_eq!(reached(&write), ["open-target"]);

        let mut required_write = write.clone().with_access_reason_requirement(true);
        assert_eq!(
            required_write.bind_access_reason(&headers),
            Err(AccessBindingRefusal::ReasonRequired)
        );

        headers.insert(ACCESS_REASON_HEADER, HeaderValue::from_static("cmV2aWV3"));
        write.bind_access_reason(&headers).unwrap();
        assert_eq!(reached(&write), ["open-target", "reason-target"]);
        assert_eq!(write.access_reason(), None);
        required_write.bind_access_reason(&headers).unwrap();
        assert_eq!(reached(&required_write), ["open-target", "reason-target"]);
        assert_eq!(required_write.access_reason(), Some("review"));
    }

    #[test]
    fn authenticated_context_preserves_identity_values_larger_than_review_protocol_bounds() {
        let identity = registry_review_client::HumanIdentity {
            issuer: format!("https://identity.example/{}", "i".repeat(300)),
            principal_claim: "sub".to_owned(),
            subject: "s".repeat(300),
        };
        let claims = VerifiedRequestClaims::authenticated(
            "sub",
            "ordinary-principal",
            BTreeSet::new(),
            None,
            BTreeMap::new(),
        )
        .unwrap()
        .with_human_identity(Some(identity.clone()))
        .expect("authentication supports the configured OIDC claim bounds");
        assert_eq!(claims.human_identity(), Some(&identity));
        assert!(
            identity.check().is_err(),
            "review submission remains bounded"
        );
    }

    #[test]
    fn with_caller_issuer_refuses_reserved_engine_namespace() {
        for reserved in [
            "urn:registry-breg:embedded",
            "urn:registry-breg:embedded-issuer",
            "urn:registry-breg:hook-delivery",
        ] {
            let claims = VerifiedRequestClaims::authenticated(
                "sub",
                "alice",
                BTreeSet::new(),
                None,
                BTreeMap::new(),
            )
            .unwrap();
            assert_eq!(
                claims.with_caller_issuer(reserved),
                Err(VerifiedContextError::InvalidDirectValue),
                "{reserved}"
            );
        }
    }

    #[test]
    fn authenticated_refuses_blank_principal() {
        for blank in ["", " ", "   ", "\u{00A0}"] {
            assert_eq!(
                VerifiedRequestClaims::authenticated(
                    "sub",
                    blank,
                    BTreeSet::new(),
                    None,
                    BTreeMap::new(),
                ),
                Err(VerifiedContextError::InvalidDirectValue),
                "blank principal {blank:?} must be refused"
            );
        }
    }
}
