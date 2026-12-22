// SPDX-License-Identifier: Apache-2.0

//! Base Registry Engine audit entries and the pre-I/O release gate.
//!
//! Every audited request writes a `request` entry before protected I/O and a
//! `response` entry with its outcome, both through the one platform
//! [`AuditWriter`] the process opened at startup and both correlated by the
//! request id Base Registry Engine minted. A refusal is one `response` entry.
//! A request that goes on to protected I/O holds its attempt as an
//! [`AuditRequest`] until its terminal or refusal entry answers it; one that
//! ends first writes an `unfinished` response, so no attempt stays unpaired.
//! Entries carry keyed references and closed-vocabulary terms, never a raw
//! principal, record id, selector, token, or free text.

use registry_platform_audit::{
    AuditEntry, AuditKeyHasher, AuditProfile, AuditRequest, AuditWriter, CallContextActingFor,
    CallContextAudit, CallContextPerson, FunctionCallMeta,
};
use registry_platform_hooks::delivery::{hook_audit_entry, DeliveryAuditRecord};
use registry_platform_oidc::call_context::VerifiedCallContext;
use registry_platform_oidc::mandate::{MandateBasis, MandateCheckAnswer};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::AdmittedMandateCheck;
use crate::correlation::RequestCorrelation;
use crate::model::HttpMethod;
use crate::postgres::{ActionClaimContext, ClaimContext, ExpectedRegistryIdentity};

/// Schema of request, read, mutation, action, and refusal entries.
pub const AUDIT_SCHEMA: &str = "breg-audit/v3";
pub(crate) const MANDATE_CHECK_OPERATION: &str = "mandate-checks.check";
/// Schema of hook delivery entries.
pub const HOOK_AUDIT_SCHEMA: &str = "breg-hook-audit/v1";
/// The `event` every hook delivery entry carries.
pub const HOOK_AUDIT_EVENT: &str = "breg.hook-delivery";
/// Keyed-reference domain of the event a hook delivery belongs to.
const HOOK_EVENT_REFERENCE_DOMAIN: &str = "breg-hook-event-v1";
/// Keyed-reference domain of one compiled hook delivery.
const HOOK_DELIVERY_REFERENCE_DOMAIN: &str = "breg-hook-delivery-v1";
/// Keyed-reference domain of the party a caller acts for on one request.
const ACTING_FOR_REFERENCE_DOMAIN: &str = "breg-acting-for-v1";
/// The process role operator commands append under, beside the runtime's
/// destination.
pub const COMPANION_PROCESS_ROLE: &str = "bregctl";

/// One membership row locked to admit a write, projected into the terminal
/// audit entry as keyed references.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct AuditedMembershipRow {
    pub record_type: String,
    pub record_id: Uuid,
    pub record_revision: i64,
}

fn membership_record(
    hasher: &AuditKeyHasher,
    activation: &str,
    record_type: &str,
    record_id: Uuid,
    revision: i64,
) -> Result<Value, RegistryAuditError> {
    let reference = hasher
        .audit_reference_hash("breg-record-v1", activation, &record_id.to_string())
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    Ok(json!({
        "recordType": record_type,
        "recordReference": reference,
        "recordRevision": revision,
    }))
}

/// Keyed reference for the party named in `Registry-Acting-For`.
#[doc(hidden)]
pub fn acting_for_reference(
    hasher: &AuditKeyHasher,
    scope: &str,
    party: Uuid,
) -> Result<String, RegistryAuditError> {
    hasher
        .audit_reference_hash(ACTING_FOR_REFERENCE_DOMAIN, scope, &party.to_string())
        .map_err(|_| RegistryAuditError::InvalidContext)
}

/// The keyed reference profile and the audit writer one process audits with.
///
/// The profile derives every keyed reference an entry carries; the writer is
/// the single destination this process appends to. Clones share the writer.
#[derive(Clone)]
pub struct RegistryAudit {
    profile: AuditProfile,
    writer: AuditWriter,
}

impl std::fmt::Debug for RegistryAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryAudit")
            .field("profile", &"<redacted>")
            .field("writer", &self.writer)
            .finish()
    }
}

impl RegistryAudit {
    #[must_use]
    pub fn new(profile: AuditProfile, writer: AuditWriter) -> Self {
        Self { profile, writer }
    }

    #[must_use]
    pub fn profile(&self) -> &AuditProfile {
        &self.profile
    }

    #[must_use]
    pub fn writer(&self) -> &AuditWriter {
        &self.writer
    }

    /// Open the audit handle an operator command appends to while the runtime
    /// may hold the configured destination. A file destination becomes its
    /// `bregctl` sibling (`audit.jsonl` becomes `audit.bregctl.jsonl`) under
    /// its own single-writer lock; `stdout` becomes `stderr`, so the
    /// command's own report keeps stdout.
    pub async fn open_companion(
        config: &crate::runtime_config::RuntimeConfig,
    ) -> Result<Self, RegistryAuditError> {
        let profile = config
            .audit_profile()
            .map_err(|_| RegistryAuditError::Unavailable)?;
        let destination = config
            .audit()
            .destination()
            .for_process(COMPANION_PROCESS_ROLE)
            .map_err(|_| RegistryAuditError::Unavailable)?;
        let writer = AuditWriter::open(destination, config.posture())
            .await
            .map_err(|_| RegistryAuditError::Unavailable)?;
        Ok(Self::new(profile, writer))
    }

    /// Append a `request` entry and return the handle that owes its
    /// `response`. Dropped unanswered, the handle writes `unfinished` as the
    /// response under the entry's schema and correlation.
    pub(crate) async fn begin(
        &self,
        entry: AuditEntry,
        unfinished: Value,
    ) -> Result<AuditRequest, RegistryAuditError> {
        if entry.phase() != registry_platform_audit::AuditPhase::Request {
            return Err(RegistryAuditError::InvalidContext);
        }
        self.writer
            .begin(
                entry.schema(),
                entry.correlation(),
                entry.record().clone(),
                unfinished,
            )
            .await
            .map_err(|_| RegistryAuditError::Unavailable)
    }

    /// Append one entry. A refused append is the audit-unavailable refusal:
    /// the caller performs no protected I/O and releases no disclosure.
    pub async fn append(&self, entry: AuditEntry) -> Result<(), RegistryAuditError> {
        self.writer
            .append(entry)
            .await
            .map_err(|_| RegistryAuditError::Unavailable)
    }

    /// Append the entries a committed transaction collected, oldest first.
    pub(crate) async fn append_all(
        &self,
        entries: Vec<AuditEntry>,
    ) -> Result<(), RegistryAuditError> {
        for entry in entries {
            self.append(entry).await?;
        }
        Ok(())
    }
}

/// Verified client, authority and call attribution retained for keyed audit projection.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct RequestAuditContext {
    client: Option<String>,
    call_context: Option<std::sync::Arc<VerifiedCallContext>>,
    /// Only the grant that accepted the statement can supply attribution.
    pub(crate) stated: Option<Box<StatedAttribution>>,
    /// The caller's kind, `None` when no rule settled it, beside the grant or
    /// delegated authority it acted under.
    authorization: Option<(Option<registry_platform_oidc::ActorKind>, AuditedAuthority)>,
    /// The issuer the caller is recorded under, absent where the registry
    /// has one issuer entry. See [`principal_pseudonym`].
    caller_issuer: Option<String>,
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct StatedAttribution {
    pub actor: String,
    /// Absent on a pre-lookup refusal when the fitted grants disagree.
    pub source_label: Option<String>,
}

#[derive(Clone, Eq, PartialEq)]
enum AuditedAuthority {
    Grant {
        grant: registry_platform_oidc::GrantClaims,
        actor: Option<String>,
    },
    Delegated {
        principal: String,
        actor: String,
    },
}
/// The kind an authorization audit event records for a caller no rule gave a
/// kind.
const UNSPECIFIED_ACTOR_KIND: &str = "unspecified";

/// The audit classes of a principal: recorded under no issuer, then under an
/// issuer.
const PRINCIPAL_CLASSES: (&str, &str) = ("breg-principal-v1", "breg-issuer-principal-v1");
/// The audit classes of an agent acting for a principal, as
/// [`PRINCIPAL_CLASSES`].
const ACTOR_CLASSES: (&str, &str) = ("breg-actor-v1", "breg-issuer-actor-v1");
/// The audit classes of an ingestion caller, as [`PRINCIPAL_CLASSES`].
const INGESTION_PRINCIPAL_CLASSES: (&str, &str) = (
    "breg-ingestion-principal-v1",
    "breg-issuer-ingestion-principal-v1",
);

/// The keyed audit pseudonym of `principal` under `scope`.
///
/// A principal recorded under no issuer (a caller where the registry has one
/// issuer entry, or a context no token produced) is referenced over the
/// principal alone, so one issuer entry keeps every pseudonym it always
/// wrote. With more than one entry, every caller is recorded under the issuer
/// of the entry that verified its token, whatever the entry ids, and is
/// referenced over the issuer and the principal in a class of its own. One
/// subject from two issuers is then two pseudonyms, and neither matches a
/// principal recorded under no issuer. Going from one issuer entry to more
/// changes the principal and actor pseudonyms of every caller, as rotating
/// the audit hash key does. Going back to one entry restores the one-entry
/// form.
#[doc(hidden)]
pub fn principal_pseudonym(
    hasher: &AuditKeyHasher,
    scope: &str,
    principal: &str,
    caller_issuer: Option<&str>,
) -> Result<String, RegistryAuditError> {
    caller_pseudonym(hasher, PRINCIPAL_CLASSES, scope, principal, caller_issuer)
}

/// The keyed audit pseudonym of an ingestion caller under `scope` (the
/// database id), matching [`principal_pseudonym`]'s single- vs multi-issuer
/// rule under the ingestion principal classes.
pub(crate) fn ingestion_principal_pseudonym(
    hasher: &AuditKeyHasher,
    scope: &str,
    principal: &str,
    caller_issuer: Option<&str>,
) -> Result<String, RegistryAuditError> {
    caller_pseudonym(
        hasher,
        INGESTION_PRINCIPAL_CLASSES,
        scope,
        principal,
        caller_issuer,
    )
}

fn caller_pseudonym(
    hasher: &AuditKeyHasher,
    (class, issuer_class): (&str, &str),
    scope: &str,
    subject: &str,
    caller_issuer: Option<&str>,
) -> Result<String, RegistryAuditError> {
    let reference = match caller_issuer {
        None => hasher.audit_reference_hash(class, scope, subject),
        Some(issuer) => {
            let canonical = registry_platform_canonical_json::canonicalize_json(
                &json!({"issuer": issuer, "subject": subject}),
            )
            .map_err(|_| RegistryAuditError::InvalidContext)?;
            let canonical =
                std::str::from_utf8(&canonical).map_err(|_| RegistryAuditError::InvalidContext)?;
            hasher.audit_reference_hash(issuer_class, scope, canonical)
        }
    };
    reference.map_err(|_| RegistryAuditError::InvalidContext)
}

impl std::fmt::Debug for RequestAuditContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequestAuditContext(<redacted>)")
    }
}
impl RequestAuditContext {
    pub(crate) fn from_claims(claims: &crate::api::VerifiedRequestClaims) -> Option<Self> {
        let client = claims.requester_client().map(str::to_owned);
        let call_context = claims.call_context().cloned();
        if client.is_none() && call_context.is_none() {
            return None;
        }
        let actor = claims.actor_subject().map(str::to_owned);
        let authority = match (claims.grant(), actor) {
            (Some(grant), actor) => Some(AuditedAuthority::Grant {
                grant: grant.clone(),
                actor,
            }),
            (None, Some(actor)) => Some(AuditedAuthority::Delegated {
                principal: claims.principal()?.to_owned(),
                actor,
            }),
            (None, None) => None,
        };
        Some(Self {
            client,
            call_context,
            stated: None,
            authorization: authority.map(|authority| (claims.actor_kind(), authority)),
            caller_issuer: claims.caller_issuer().map(str::to_owned),
        })
    }

    #[cfg(test)]
    pub(crate) fn client_only(client: &str) -> Self {
        Self {
            client: Some(client.to_owned()),
            call_context: None,
            stated: None,
            authorization: None,
            caller_issuer: None,
        }
    }

    fn fields(
        context: Option<&Self>,
        profile: &AuditProfile,
        scope: &str,
        operation: &str,
        allowed: Option<bool>,
    ) -> Result<serde_json::Map<String, Value>, RegistryAuditError> {
        use registry_platform_audit::{AuthorizationAuditEvent, AuthorizationOutcome};
        let Some(
            context @ Self {
                client: Some(client),
                ..
            },
        ) = context
        else {
            return Ok(serde_json::Map::new());
        };
        let hasher = profile.key_hasher();
        let pseudonym = |domain, value| {
            hasher
                .audit_reference_hash(domain, scope, value)
                .map_err(|_| RegistryAuditError::InvalidContext)
        };
        let client_reference = pseudonym("breg-client-v1", client)?;
        let mut fields =
            serde_json::Map::from_iter([("clientReference".to_owned(), json!(client_reference))]);
        let (Some((actor_kind, authority)), Some(allowed)) = (&context.authorization, allowed)
        else {
            return Ok(fields);
        };
        let (principal, grant, actor) = match authority {
            AuditedAuthority::Grant { grant, actor } => {
                (grant.principal(), Some(grant), actor.as_deref())
            }
            AuditedAuthority::Delegated { principal, actor } => {
                (principal.as_str(), None, Some(actor.as_str()))
            }
        };
        let caller_issuer = context.caller_issuer.as_deref();
        // BREG records purpose presence, never the purpose value.
        let event = AuthorizationAuditEvent::without_purpose(
            actor_kind.map_or(UNSPECIFIED_ACTOR_KIND, |kind| kind.as_str()),
            principal_pseudonym(&hasher, scope, principal, caller_issuer)?,
            client_reference,
            grant
                .map(|grant| pseudonym("breg-grant-v1", grant.id()))
                .transpose()?,
            grant
                .map(|grant| pseudonym("breg-approver-v1", grant.approver()))
                .transpose()?,
            operation,
            if allowed {
                AuthorizationOutcome::Allowed
            } else {
                AuthorizationOutcome::Denied
            },
            if allowed {
                "authorization.allowed"
            } else {
                "authorization.refused"
            },
        )
        .map_err(|_| RegistryAuditError::InvalidContext)?;
        let mut value =
            serde_json::to_value(event).map_err(|_| RegistryAuditError::InvalidContext)?;
        if let Some(grant) = grant {
            value["sourceIssuer"] = json!(grant.source_issuer());
            value["expiresAt"] = json!(grant.exp());
        }
        // The verified caller acting for the principal, never its raw subject.
        if let Some(actor) = actor {
            value["actorPseudonym"] = json!(caller_pseudonym(
                &hasher,
                ACTOR_CLASSES,
                scope,
                actor,
                caller_issuer
            )?);
        }
        fields.insert("authorization".to_owned(), value);
        Ok(fields)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreIoAuditKind {
    Attempt,
    Refusal,
}

pub struct PreIoAudit<'a> {
    pub kind: PreIoAuditKind,
    pub method: HttpMethod,
    pub operation_id: &'a str,
    pub target_record: Option<&'a str>,
    /// Why the refusal happened, drawn from a closed vocabulary the caller
    /// owns. It is a fixed term, never a value read from the request or the
    /// record.
    pub refusal_reason: Option<&'a str>,
    pub correlation: &'a RequestCorrelation,
}

/// Closed method vocabulary for refusals, including methods with no governed
/// route. Extension-method text is caller input and is minimized to `OTHER`.
#[derive(Clone, Copy)]
pub(crate) enum RefusalHttpMethod {
    Governed(HttpMethod),
    Head,
    Put,
    Options,
    Connect,
    Trace,
    Other,
}

impl From<HttpMethod> for RefusalHttpMethod {
    fn from(method: HttpMethod) -> Self {
        Self::Governed(method)
    }
}

impl RefusalHttpMethod {
    pub(crate) fn from_request(method: &axum::http::Method) -> Self {
        match *method {
            axum::http::Method::GET => HttpMethod::Get.into(),
            axum::http::Method::POST => HttpMethod::Post.into(),
            axum::http::Method::PATCH => HttpMethod::Patch.into(),
            axum::http::Method::DELETE => HttpMethod::Delete.into(),
            axum::http::Method::HEAD => Self::Head,
            axum::http::Method::PUT => Self::Put,
            axum::http::Method::OPTIONS => Self::Options,
            axum::http::Method::CONNECT => Self::Connect,
            axum::http::Method::TRACE => Self::Trace,
            _ => Self::Other,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Governed(method) => method_name(method),
            Self::Head => "HEAD",
            Self::Put => "PUT",
            Self::Options => "OPTIONS",
            Self::Connect => "CONNECT",
            Self::Trace => "TRACE",
            Self::Other => "OTHER",
        }
    }
}

/// Closed, value-free causes for a concealed read refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadRefusalReason {
    SurfaceUnavailable,
    ProfileAdmission,
    SelectOverreach,
}

impl ReadRefusalReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SurfaceUnavailable => "surface_unavailable",
            Self::ProfileAdmission => "profile_admission",
            Self::SelectOverreach => "select_overreach",
        }
    }
}

pub(crate) struct HttpRefusalAudit<'a> {
    pub refusal_reason: Option<ReadRefusalReason>,
    pub context: Option<RequestAuditContext>,
    pub method: RefusalHttpMethod,
    pub operation_id: &'a str,
    pub target_record: Option<&'a str>,
    pub action_id: Option<&'a str>,
    pub principal: Option<&'a str>,
    /// The issuer `principal` is recorded under, absent where the registry
    /// has one issuer entry.
    pub caller_issuer: Option<&'a str>,
    pub selected_access_profile: Option<&'a str>,
    pub purpose_present: bool,
    pub acting_for: Option<Uuid>,
    pub correlation: &'a RequestCorrelation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RegistryAuditError {
    #[error("audit context is invalid")]
    InvalidContext,
    #[error("audit destination is unavailable")]
    Unavailable,
}

pub(crate) struct TerminalAudit {
    pub context: Option<RequestAuditContext>,
    pub outcome: TerminalAuditOutcome,
    pub method: HttpMethod,
    pub operation_id: String,
    pub entity_id: Option<String>,
    pub action_id: Option<String>,
    // Legacy internal name: callers supply the activation UUID. Preserve
    // this value as the reference-hash context; emit it as activationId.
    pub package_revision: String,
    pub selected_access_profile: String,
    pub purpose_present: bool,
    pub principal_reference: Option<String>,
    pub record_reference: Option<String>,
    pub record_revision: Option<i64>,
    pub result_count: Option<usize>,
    pub field_set_reference: Option<String>,
    pub acting_for: Option<Uuid>,
    pub memberships: Vec<AuditedMembershipRow>,
    pub hierarchy_move: Option<crate::hierarchy::HierarchyMoveSummary>,
    pub correlation: RequestCorrelation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TerminalAuditOutcome {
    Committed,
    Replayed,
    Returned,
    Empty,
    Unresolved,
    Refused,
}

/// Append one minimized refusal before protected record I/O: the single
/// `response` entry of a request that performs no protected I/O, or the one
/// that answers the attempt a request holds. An attempt goes through
/// [`begin_pre_io_audit`], which owes its response, so this refuses one.
pub async fn record_pre_io_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &ClaimContext,
    event: PreIoAudit<'_>,
) -> Result<(), RegistryAuditError> {
    if event.kind != PreIoAuditKind::Refusal {
        return Err(RegistryAuditError::InvalidContext);
    }
    let record = pre_io_record(audit, expected, claims, &event)?;
    audit
        .append(pre_io_entry(event.kind, event.correlation, record))
        .await
}

/// Append the attempt `request` entry of a request that goes on to protected
/// I/O, and return the handle that owes its `response`. The terminal or
/// refusal entry the request writes under its request id answers it; a
/// request that returns, fails, or is canceled first writes an `unfinished`
/// response naming only the operation and the request when the handle is
/// dropped, so no attempt is left unpaired.
pub(crate) async fn begin_pre_io_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &ClaimContext,
    event: PreIoAudit<'_>,
) -> Result<AuditRequest, RegistryAuditError> {
    if event.kind != PreIoAuditKind::Attempt {
        return Err(RegistryAuditError::InvalidContext);
    }
    let record = pre_io_record(audit, expected, claims, &event)?;
    begin_attempt(audit, event.correlation, record).await
}

/// Statistics readers may have no entity grant. Their admitted profile is an
/// HTTP authority, not a forged record-read claim context.
pub(crate) async fn begin_statistics_pre_io_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    context: &crate::api::AuthorizedRequestContext,
    event: PreIoAudit<'_>,
) -> Result<AuditRequest, RegistryAuditError> {
    if event.kind != PreIoAuditKind::Attempt
        || event.target_record.is_some()
        || event.operation_id.is_empty()
        || context.principal().is_none()
        || !profile_is_keyed(audit.profile())
    {
        return Err(RegistryAuditError::InvalidContext);
    }
    expected
        .validate()
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let principal_reference = context
        .principal()
        .map(|principal| {
            principal_pseudonym(
                &audit.profile().key_hasher(),
                &expected.activation_id,
                principal,
                context.caller_issuer(),
            )
        })
        .transpose()?;
    let mut record = json!({
        "phase":"attempt", "method":method_name(event.method),
        "operationId":event.operation_id,
        "requestId":event.correlation.request_id().to_string(),
        "traceId":event.correlation.trace_id().as_str(),
        "activationId":expected.activation_id,
        "selectedAccessProfile":context.selected_profile(),
        "purposePresent":context.purpose().is_some(),
        "principalReference":principal_reference,
        "recordReference":null,
    });
    extend_pre_io_context(
        &mut record,
        context.audit_context(),
        None,
        audit.profile(),
        expected,
        &event,
    )?;
    begin_attempt(audit, event.correlation, record).await
}

fn mandate_check_record(
    profile: &AuditProfile,
    expected: &ExpectedRegistryIdentity,
    check: &AdmittedMandateCheck,
    service_authorized: Option<bool>,
) -> Result<Value, RegistryAuditError> {
    let claims = &check.claims;
    let principal = claims
        .principal()
        .ok_or(RegistryAuditError::InvalidContext)?;
    let reference = principal_pseudonym(
        &profile.key_hasher(),
        &expected.activation_id,
        principal,
        claims.caller_issuer(),
    )?;
    let mut record = json!({
        "method": "POST",
        "operationId": MANDATE_CHECK_OPERATION,
        "requestId": check.correlation.request_id().to_string(),
        "traceId": check.correlation.trace_id().as_str(),
        "activationId": expected.activation_id,
        "purposePresent": claims.purpose().is_some(),
        "principalReference": reference,
        "basis": check.request.basis,
        "recordType": check.request.mandate_source,
        "operation": check.request.operation,
    });
    record
        .as_object_mut()
        .ok_or(RegistryAuditError::InvalidContext)?
        .extend(RequestAuditContext::fields(
            RequestAuditContext::from_claims(claims).as_ref(),
            profile,
            &expected.activation_id,
            MANDATE_CHECK_OPERATION,
            service_authorized,
        )?);
    Ok(record)
}

pub(crate) async fn begin_mandate_check_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    check: &AdmittedMandateCheck,
) -> Result<AuditRequest, RegistryAuditError> {
    let profile = audit.profile();
    if !profile_is_keyed(profile) {
        return Err(RegistryAuditError::InvalidContext);
    }
    expected
        .validate()
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let mut record = mandate_check_record(profile, expected, check, None)?;
    record["phase"] = json!("attempt");
    if let Some((context, register)) = &check.context {
        // Admission matched these exact actor and party values to the signed
        // context. They never replace the service's own principal or client.
        let hasher = profile.key_hasher();
        let person = CallContextPerson {
            sign_in_issuer: &check.request.actor.issuer,
            subject: &check.request.actor.subject,
            sign_in: context
                .sign_in()
                .ok_or(RegistryAuditError::InvalidContext)?,
        };
        let party = CallContextActingFor {
            register,
            party: &check.request.party.to_string(),
        };
        let context = match context.function() {
            Some((function, declaration_digest)) => CallContextAudit::person_function(
                Some(&hasher),
                FunctionCallMeta {
                    call_id: context.call_id(),
                    function,
                    declaration_digest,
                },
                person,
                Some(party),
                None,
            ),
            None => CallContextAudit::direct_page(Some(&hasher), context.call_id(), person, party),
        }
        .map_err(|_| RegistryAuditError::InvalidContext)?;
        record["callContext"] = json!(context);
    }
    begin_attempt(audit, &check.correlation, record).await
}

pub(crate) fn mandate_check_terminal_record(
    profile: &AuditProfile,
    expected: &ExpectedRegistryIdentity,
    check: &AdmittedMandateCheck,
    result: &Result<MandateCheckAnswer, crate::api::ReadServiceError>,
) -> Result<Value, RegistryAuditError> {
    // The service was authorized to ask even when the person holds no mandate.
    let mut record = mandate_check_record(profile, expected, check, Some(true))?;
    record["phase"] = json!("terminal");
    match result {
        Ok(MandateCheckAnswer::Allowed { mandate }) => {
            let mut membership = membership_record(
                &profile.key_hasher(),
                &expected.activation_id,
                mandate.source.as_str(),
                mandate.record_id,
                mandate.revision,
            )?;
            if let Some(age) = mandate.copy_age_seconds {
                membership["copyAgeSeconds"] = json!(age);
            }
            record["outcome"] = json!("allowed");
            record["memberships"] = Value::Array(vec![membership]);
        }
        Ok(MandateCheckAnswer::Refused {}) => record["outcome"] = json!("refused"),
        Err(_) => record["outcome"] = json!("unavailable"),
    }
    Ok(record)
}

/// Attempt entry for `GET /v1/acting-for/parties`, which spans all reachable
/// profiles of the verified person rather than selecting one access profile.
pub(crate) async fn begin_acting_for_parties_pre_io_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &crate::api::VerifiedRequestClaims,
    correlation: &RequestCorrelation,
) -> Result<AuditRequest, RegistryAuditError> {
    let profile = audit.profile();
    let Some(principal) = claims.principal() else {
        return Err(RegistryAuditError::InvalidContext);
    };
    if !profile_is_keyed(profile) {
        return Err(RegistryAuditError::InvalidContext);
    }
    expected
        .validate()
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let principal_reference = principal_pseudonym(
        &profile.key_hasher(),
        &expected.activation_id,
        principal,
        claims.caller_issuer(),
    )?;
    let event = PreIoAudit {
        kind: PreIoAuditKind::Attempt,
        method: HttpMethod::Get,
        operation_id: "acting-for.parties.list",
        target_record: None,
        refusal_reason: None,
        correlation,
    };
    let mut record = json!({
        "phase": "attempt",
        "method": "GET",
        "operationId": event.operation_id,
        "requestId": correlation.request_id().to_string(),
        "traceId": correlation.trace_id().as_str(),
        "activationId": expected.activation_id,
        "purposePresent": claims.purpose().is_some(),
        "principalReference": principal_reference,
    });
    let audit_context = RequestAuditContext::from_claims(claims);
    extend_pre_io_context(
        &mut record,
        audit_context.as_ref(),
        None,
        profile,
        expected,
        &event,
    )?;
    begin_attempt(audit, correlation, record).await
}

/// Terminal entry for `GET /v1/acting-for/parties`.
pub(crate) fn acting_for_parties_terminal_entry(
    profile: &AuditProfile,
    expected: &ExpectedRegistryIdentity,
    claims: &crate::api::VerifiedRequestClaims,
    result_count: usize,
    correlation: RequestCorrelation,
) -> Result<AuditEntry, RegistryAuditError> {
    let Some(principal) = claims.principal() else {
        return Err(RegistryAuditError::InvalidContext);
    };
    if !profile_is_keyed(profile) {
        return Err(RegistryAuditError::InvalidContext);
    }
    expected
        .validate()
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let principal_reference = principal_pseudonym(
        &profile.key_hasher(),
        &expected.activation_id,
        principal,
        claims.caller_issuer(),
    )?;
    let outcome = if result_count == 0 {
        TerminalAuditOutcome::Empty
    } else {
        TerminalAuditOutcome::Returned
    };
    let audit_context = RequestAuditContext::from_claims(claims);
    let context = RequestAuditContext::fields(
        audit_context.as_ref(),
        profile,
        &expected.activation_id,
        "acting-for.parties.list",
        Some(true),
    )?;
    let mut record = serde_json::Map::from_iter([
        ("phase".to_owned(), Value::String("terminal".to_owned())),
        (
            "outcome".to_owned(),
            Value::String(
                match outcome {
                    TerminalAuditOutcome::Empty => "empty",
                    _ => "returned",
                }
                .to_owned(),
            ),
        ),
        ("method".to_owned(), Value::String("GET".to_owned())),
        (
            "operationId".to_owned(),
            Value::String("acting-for.parties.list".to_owned()),
        ),
        (
            "requestId".to_owned(),
            Value::String(correlation.request_id().to_string()),
        ),
        (
            "traceId".to_owned(),
            Value::String(correlation.trace_id().as_str().to_owned()),
        ),
        (
            "activationId".to_owned(),
            Value::String(expected.activation_id.clone()),
        ),
        (
            "purposePresent".to_owned(),
            Value::Bool(claims.purpose().is_some()),
        ),
        (
            "principalReference".to_owned(),
            Value::String(principal_reference),
        ),
        ("resultCount".to_owned(), json!(result_count)),
    ]);
    record.extend(context);
    Ok(response_entry(correlation.request_id().to_string(), record))
}

pub(crate) struct StatisticsTerminalAudit<'a> {
    pub read: ReadTerminalAudit,
    pub dataset_id: &'a str,
    pub period_code: Option<&'a str>,
    /// The requested range of a `read-exact` read, recorded in clear.
    pub period_range: Option<(&'a str, &'a str)>,
    pub version: Option<i64>,
    pub status: Option<&'a str>,
    pub content_digest: Option<&'a str>,
}

/// Statistical audit summaries carry references and lifecycle metadata only.
/// Cell values never enter the audit serializer.
pub(crate) fn statistics_terminal_entry(
    profile: &AuditProfile,
    summary: StatisticsTerminalAudit<'_>,
) -> Result<AuditEntry, RegistryAuditError> {
    let correlation = summary.read.terminal.correlation.request_id().to_string();
    let package_revision = summary.read.terminal.package_revision.clone();
    let mut record = terminal_record(summary.read.terminal, profile)?;
    let hasher = profile.key_hasher();
    let dataset_reference = hasher
        .audit_reference_hash(
            "breg-statistical-dataset-v1",
            &package_revision,
            summary.dataset_id,
        )
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    record.insert(
        "statisticalDatasetReference".to_owned(),
        json!(dataset_reference),
    );
    if let Some(period) = summary.period_code {
        let reference = hasher
            .audit_reference_hash("breg-statistical-period-v1", &package_revision, period)
            .map_err(|_| RegistryAuditError::InvalidContext)?;
        record.insert("periodReference".to_owned(), json!(reference));
    }
    if let Some((from, to)) = summary.period_range {
        record.insert("periodFrom".to_owned(), json!(from));
        record.insert("periodTo".to_owned(), json!(to));
    }
    for (field, value) in [
        ("version", summary.version.map(|v| json!(v))),
        ("status", summary.status.map(|v| json!(v))),
        ("contentDigest", summary.content_digest.map(|v| json!(v))),
        (
            "queryReference",
            summary.read.query_reference.map(|v| json!(v)),
        ),
        (
            "rowBoundaryReference",
            summary.read.row_boundary_reference.map(|v| json!(v)),
        ),
    ] {
        if let Some(value) = value {
            record.insert(field.to_owned(), value);
        }
    }
    Ok(response_entry(correlation, record))
}

fn pre_io_record(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &ClaimContext,
    event: &PreIoAudit<'_>,
) -> Result<Value, RegistryAuditError> {
    let profile = audit.profile();
    if event.operation_id.is_empty() || !profile_is_keyed(profile) {
        return Err(RegistryAuditError::InvalidContext);
    }
    expected
        .validate()
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let key_hasher = profile.key_hasher();
    let principal_reference = claims
        .principal()
        .map(|principal| {
            principal_pseudonym(
                &key_hasher,
                &expected.activation_id,
                principal,
                claims.caller_issuer(),
            )
        })
        .transpose()?;
    let record_reference = event
        .target_record
        .map(|record| {
            key_hasher.audit_reference_hash("breg-record-v1", &expected.activation_id, record)
        })
        .transpose()
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let mut record = json!({
        "phase": pre_io_phase_name(event.kind),
        "method": method_name(event.method),
        "operationId": event.operation_id,
        "requestId": event.correlation.request_id().to_string(),
        "traceId": event.correlation.trace_id().as_str(),
        "activationId": expected.activation_id,
        "selectedAccessProfile": claims.access_profile(),
        "purposePresent": claims.purpose().is_some(),
        "principalReference": principal_reference,
        "recordReference": record_reference,
    });
    extend_pre_io_context(
        &mut record,
        claims.audit_context(),
        claims.acting_for(),
        profile,
        expected,
        event,
    )?;
    insert_refusal_reason(&mut record, event.refusal_reason);
    Ok(record)
}

/// [`record_pre_io_audit`] for a governed action request.
pub(crate) async fn record_action_pre_io_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &ActionClaimContext,
    event: PreIoAudit<'_>,
) -> Result<(), RegistryAuditError> {
    if event.kind != PreIoAuditKind::Refusal {
        return Err(RegistryAuditError::InvalidContext);
    }
    let record = action_pre_io_record(audit, expected, claims, &event)?;
    audit
        .append(pre_io_entry(event.kind, event.correlation, record))
        .await
}

/// [`begin_pre_io_audit`] for a governed action request.
pub(crate) async fn begin_action_pre_io_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &ActionClaimContext,
    event: PreIoAudit<'_>,
) -> Result<AuditRequest, RegistryAuditError> {
    if event.kind != PreIoAuditKind::Attempt {
        return Err(RegistryAuditError::InvalidContext);
    }
    let record = action_pre_io_record(audit, expected, claims, &event)?;
    begin_attempt(audit, event.correlation, record).await
}

/// Terminal audit entry for one dry-run Action availability observation.
/// Carries only keyed references and a closed-vocabulary outcome, never a value.
pub(crate) struct AvailabilityTerminalAudit<'a> {
    pub context: Option<RequestAuditContext>,
    pub action_id: &'a str,
    pub operation_id: &'a str,
    pub entity_id: &'a str,
    pub target_record: &'a str,
    pub package_revision: &'a str,
    pub selected_access_profile: &'a str,
    pub purpose_present: bool,
    pub principal: &'a str,
    pub caller_issuer: Option<&'a str>,
    pub record_revision: Option<i64>,
    pub acting_for: Option<Uuid>,
    pub availability_outcome: &'static str,
    pub correlation: RequestCorrelation,
}

fn valid_availability_outcome(outcome: &str) -> bool {
    matches!(
        outcome,
        "available"
            | "guard-not-satisfied"
            | "input-rule-failed"
            | "plan-refused"
            | "record-rule-failed"
            | "outside-boundary"
            | "input-required"
            | "not-disclosed"
            | "external-call"
            | "dry-run"
            | "refused"
            | "unavailable"
    )
}

/// Begin the paired pre-I/O `attempt` audit entry for a dry-run availability
/// observation before opening its `READ ONLY` transaction.
pub(crate) async fn begin_availability_pre_io_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &ActionClaimContext,
    operation_id: &str,
    target_record: &str,
    correlation: &RequestCorrelation,
) -> Result<AuditRequest, RegistryAuditError> {
    let profile = audit.profile();
    if operation_id.is_empty() || target_record.is_empty() || !profile_is_keyed(profile) {
        return Err(RegistryAuditError::InvalidContext);
    }
    expected
        .validate()
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let key_hasher = profile.key_hasher();
    let principal_reference = principal_pseudonym(
        &key_hasher,
        &expected.activation_id,
        claims.principal(),
        claims.caller_issuer(),
    )?;
    let record_reference = key_hasher
        .audit_reference_hash("breg-record-v1", &expected.activation_id, target_record)
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let event = PreIoAudit {
        kind: PreIoAuditKind::Attempt,
        method: HttpMethod::Post,
        operation_id,
        target_record: Some(target_record),
        refusal_reason: None,
        correlation,
    };
    let mut record = json!({
        "phase": pre_io_phase_name(event.kind),
        "method": method_name(event.method),
        "operationId": event.operation_id,
        "requestId": event.correlation.request_id().to_string(),
        "traceId": event.correlation.trace_id().as_str(),
        "activationId": expected.activation_id,
        "selectedAccessProfile": claims.access_profile(),
        "purposePresent": claims.purpose().is_some(),
        "principalReference": principal_reference,
        "actionId": claims.action_id(),
        "recordReference": record_reference,
    });
    extend_pre_io_context(
        &mut record,
        claims.audit_context(),
        claims.acting_for(),
        profile,
        expected,
        &event,
    )?;
    begin_attempt(audit, correlation, record).await
}

/// Build the paired terminal `response` audit record for a dry-run availability
/// observation after closing its `READ ONLY` transaction, ready for
/// [`AuditRequest::finish`].
pub(crate) fn availability_terminal_record(
    profile: &AuditProfile,
    event: AvailabilityTerminalAudit<'_>,
) -> Result<Value, RegistryAuditError> {
    if event.operation_id.is_empty()
        || event.action_id.is_empty()
        || event.entity_id.is_empty()
        || event.target_record.is_empty()
        || !valid_availability_outcome(event.availability_outcome)
        || !profile_is_keyed(profile)
    {
        return Err(RegistryAuditError::InvalidContext);
    }
    let key_hasher = profile.key_hasher();
    let principal_reference = principal_pseudonym(
        &key_hasher,
        event.package_revision,
        event.principal,
        event.caller_issuer,
    )?;
    let record_reference = key_hasher
        .audit_reference_hash(
            "breg-record-v1",
            event.package_revision,
            event.target_record,
        )
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let outcome = match event.availability_outcome {
        "refused" => TerminalAuditOutcome::Refused,
        "unavailable" => TerminalAuditOutcome::Unresolved,
        _ => TerminalAuditOutcome::Returned,
    };
    let mut record = terminal_record(
        TerminalAudit {
            context: event.context,
            outcome,
            method: HttpMethod::Post,
            operation_id: event.operation_id.to_owned(),
            entity_id: Some(event.entity_id.to_owned()),
            action_id: Some(event.action_id.to_owned()),
            package_revision: event.package_revision.to_owned(),
            selected_access_profile: event.selected_access_profile.to_owned(),
            purpose_present: event.purpose_present,
            principal_reference: Some(principal_reference),
            record_reference: Some(record_reference),
            record_revision: event.record_revision,
            result_count: None,
            field_set_reference: None,
            acting_for: event.acting_for,
            memberships: Vec::new(),
            hierarchy_move: None,
            correlation: event.correlation,
        },
        profile,
    )?;
    record.insert(
        "availabilityOutcome".to_owned(),
        Value::String(event.availability_outcome.to_owned()),
    );
    Ok(Value::Object(record))
}

fn action_pre_io_record(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &ActionClaimContext,
    event: &PreIoAudit<'_>,
) -> Result<Value, RegistryAuditError> {
    if event.method != HttpMethod::Post {
        return Err(RegistryAuditError::InvalidContext);
    }
    action_resource_pre_io_record(audit, expected, claims, event)
}

fn proposal_pre_io_record(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &ActionClaimContext,
    event: &PreIoAudit<'_>,
) -> Result<Value, RegistryAuditError> {
    let prefix = format!("proposals.{}.", claims.action_id());
    let operation = event
        .operation_id
        .strip_prefix(&prefix)
        .ok_or(RegistryAuditError::InvalidContext)?;
    let allowed = match event.method {
        HttpMethod::Get => matches!(
            operation,
            "get" | "list" | "get-review-context" | "get-review-status" | "message"
        ),
        HttpMethod::Post => matches!(
            operation,
            "start"
                | "add"
                | "answer"
                | "edit"
                | "submit"
                | "revise"
                | "rebase"
                | "retry"
                | "cancel"
                | "apply"
                | "get-task-grant-context"
                | "message"
        ),
        HttpMethod::Patch | HttpMethod::Delete => operation == "edit",
    };
    if !allowed {
        return Err(RegistryAuditError::InvalidContext);
    }
    action_resource_pre_io_record(audit, expected, claims, event)
}

pub(crate) async fn begin_proposal_pre_io_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &ActionClaimContext,
    event: PreIoAudit<'_>,
) -> Result<AuditRequest, RegistryAuditError> {
    if event.kind != PreIoAuditKind::Attempt {
        return Err(RegistryAuditError::InvalidContext);
    }
    let record = proposal_pre_io_record(audit, expected, claims, &event)?;
    begin_attempt(audit, event.correlation, record).await
}

pub(crate) async fn record_proposal_pre_io_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &ActionClaimContext,
    event: PreIoAudit<'_>,
) -> Result<(), RegistryAuditError> {
    if event.kind != PreIoAuditKind::Refusal {
        return Err(RegistryAuditError::InvalidContext);
    }
    let record = proposal_pre_io_record(audit, expected, claims, &event)?;
    audit
        .append(pre_io_entry(event.kind, event.correlation, record))
        .await
}

fn action_resource_pre_io_record(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    claims: &ActionClaimContext,
    event: &PreIoAudit<'_>,
) -> Result<Value, RegistryAuditError> {
    let profile = audit.profile();
    if event.operation_id.is_empty() || event.target_record.is_some() || !profile_is_keyed(profile)
    {
        return Err(RegistryAuditError::InvalidContext);
    }
    expected
        .validate()
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let key_hasher = profile.key_hasher();
    let principal_reference = principal_pseudonym(
        &key_hasher,
        &expected.activation_id,
        claims.principal(),
        claims.caller_issuer(),
    )?;
    let mut record = json!({
        "phase": pre_io_phase_name(event.kind),
        "method": method_name(event.method),
        "operationId": event.operation_id,
        "requestId": event.correlation.request_id().to_string(),
        "traceId": event.correlation.trace_id().as_str(),
        "activationId": expected.activation_id,
        "selectedAccessProfile": claims.access_profile(),
        "purposePresent": claims.purpose().is_some(),
        "principalReference": principal_reference,
        "actionId": claims.action_id(),
    });
    extend_pre_io_context(
        &mut record,
        claims.audit_context(),
        claims.acting_for(),
        profile,
        expected,
        event,
    )?;
    insert_refusal_reason(&mut record, event.refusal_reason);
    Ok(record)
}

/// A read refusal retains only the direct basis or the statement accepted by the grant.
#[derive(Clone)]
pub(crate) enum ReadPartyBasis {
    Direct(DirectPartyBasis),
    Stated(Box<StatedAttribution>),
}

/// Authentication matched the signed party to the header. Keep only the
/// classification when a read refusal drops the verified call context.
#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum DirectPartyBasis {
    PersonContext,
    OwnToken,
}

impl DirectPartyBasis {
    pub(crate) fn from_call(call: Option<&VerifiedCallContext>) -> Self {
        if call.is_some() {
            Self::PersonContext
        } else {
            Self::OwnToken
        }
    }

    pub(crate) fn from_context(context: Option<&RequestAuditContext>) -> Self {
        Self::from_call(context.and_then(|context| context.call_context.as_deref()))
    }
}

fn insert_party(
    record: &mut serde_json::Map<String, Value>,
    context: Option<&RequestAuditContext>,
    party: Uuid,
    direct_basis: DirectPartyBasis,
    hasher: &AuditKeyHasher,
    activation: &str,
) -> Result<(), RegistryAuditError> {
    let reference = acting_for_reference(hasher, activation, party)?;
    record.insert("actingForReference".into(), Value::String(reference));
    let Some(statement) = context.and_then(|context| context.stated.as_deref()) else {
        record.insert("basis".into(), json!(direct_basis));
        return Ok(());
    };
    if context.is_some_and(|context| context.client.is_none() || context.call_context.is_some()) {
        return Err(RegistryAuditError::InvalidContext);
    }
    let actor = hasher
        .audit_reference_hash(ACTOR_CLASSES.0, activation, &statement.actor)
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    record.insert("basis".into(), json!(MandateBasis::ServiceStated));
    record.insert("actorReference".into(), Value::String(actor));
    if let Some(label) = &statement.source_label {
        record.insert("sourceLabel".into(), json!(label));
    }
    if let Some(run) = statement.request_run(party) {
        let reference = hasher
            .audit_reference_hash("breg-run-v1", activation, &run.id)
            .map_err(|_| RegistryAuditError::InvalidContext)?;
        record.insert("runReference".into(), Value::String(reference));
        record.insert("runStep".into(), Value::String(run.step));
        record.insert("runAttempt".into(), json!(run.attempt));
    }
    Ok(())
}

fn extend_pre_io_context(
    record: &mut Value,
    context: Option<&RequestAuditContext>,
    acting_for: Option<Uuid>,
    profile: &AuditProfile,
    expected: &ExpectedRegistryIdentity,
    event: &PreIoAudit<'_>,
) -> Result<(), RegistryAuditError> {
    // A refusal decided the call, so it names the verified authority with
    // outcome denied. An attempt has no outcome yet: the refusal or terminal
    // record that answers it carries the authority.
    let allowed = (event.kind == PreIoAuditKind::Refusal).then_some(false);
    let fields = record
        .as_object_mut()
        .ok_or(RegistryAuditError::InvalidContext)?;
    fields.extend(RequestAuditContext::fields(
        context,
        profile,
        &expected.activation_id,
        event.operation_id,
        allowed,
    )?);
    if let Some(party) = acting_for {
        insert_party(
            fields,
            context,
            party,
            DirectPartyBasis::from_context(context),
            &profile.key_hasher(),
            &expected.activation_id,
        )?;
    }
    if matches!(event.kind, PreIoAuditKind::Attempt) {
        insert_request_call_context(record, context, profile)?;
    }
    Ok(())
}

pub(crate) fn insert_request_call_context(
    record: &mut Value,
    context: Option<&RequestAuditContext>,
    profile: &AuditProfile,
) -> Result<(), RegistryAuditError> {
    if let Some(call) = context.and_then(|context| context.call_context.as_deref()) {
        let context = call
            .to_audit(Some(&profile.key_hasher()))
            .map_err(|_| RegistryAuditError::InvalidContext)?;
        record["callContext"] = json!(context);
    }
    Ok(())
}

/// Append `record` as the attempt `request` entry of `correlation`.
async fn begin_attempt(
    audit: &RegistryAudit,
    correlation: &RequestCorrelation,
    record: Value,
) -> Result<AuditRequest, RegistryAuditError> {
    let unfinished = unfinished_record(&record);
    audit
        .writer()
        .begin(
            AUDIT_SCHEMA,
            correlation.request_id().to_string(),
            record,
            unfinished,
        )
        .await
        .map_err(|_| RegistryAuditError::Unavailable)
}

/// The `response` an attempt writes when its request ends without a
/// terminal or refusal entry: the operation, request and client reference,
/// and nothing the request read or was about to write.
fn unfinished_record(attempt: &Value) -> Value {
    let mut record = serde_json::Map::new();
    record.insert("phase".to_owned(), json!("unfinished"));
    for field in [
        "method",
        "operationId",
        "requestId",
        "traceId",
        "activationId",
        "actionId",
        "basis",
        "clientReference",
    ] {
        if let Some(value) = attempt.get(field) {
            record.insert(field.to_owned(), value.clone());
        }
    }
    Value::Object(record)
}

fn pre_io_phase_name(kind: PreIoAuditKind) -> &'static str {
    match kind {
        PreIoAuditKind::Attempt => "attempt",
        PreIoAuditKind::Refusal => "refusal",
    }
}

fn pre_io_entry(
    kind: PreIoAuditKind,
    correlation: &RequestCorrelation,
    record: Value,
) -> AuditEntry {
    let correlation = correlation.request_id().to_string();
    match kind {
        PreIoAuditKind::Attempt => AuditEntry::request(AUDIT_SCHEMA, correlation, record),
        PreIoAuditKind::Refusal => AuditEntry::response(AUDIT_SCHEMA, correlation, record),
    }
}

/// Append a minimized HTTP-layer mutation refusal when authorization failed
/// before a forged `ClaimContext` would be safe to construct. It is the single
/// `response` entry of a request that performs no protected I/O.
pub(crate) async fn record_http_refusal_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    event: HttpRefusalAudit<'_>,
) -> Result<(), RegistryAuditError> {
    let basis = event
        .acting_for
        .map(|_| DirectPartyBasis::from_context(event.context.as_ref()));
    record_http_refusal_audit_inner(audit, expected, event, basis, None).await
}

pub(crate) async fn record_read_refusal_audit(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    request: crate::api::RecordReadRefusal,
) -> Result<(), RegistryAuditError> {
    let mut event = HttpRefusalAudit {
        refusal_reason: request.refusal_reason,
        context: request.audit_context,
        method: request.method.into(),
        operation_id: &request.operation_id,
        target_record: request.target_record.as_deref(),
        action_id: None,
        principal: request.principal.as_deref(),
        caller_issuer: request.caller_issuer.as_deref(),
        selected_access_profile: request.selected_access_profile.as_deref(),
        purpose_present: request.purpose_present,
        acting_for: request.acting_for,
        correlation: &request.correlation,
    };
    let basis = match request.party_basis {
        Some(ReadPartyBasis::Direct(basis)) => Some(basis),
        Some(ReadPartyBasis::Stated(statement)) => {
            let context = event
                .context
                .as_mut()
                .ok_or(RegistryAuditError::InvalidContext)?;
            context.stated = Some(statement);
            return record_http_refusal_audit(audit, expected, event).await;
        }
        None => None,
    };
    record_http_refusal_audit_inner(audit, expected, event, basis, None).await
}

async fn record_http_refusal_audit_inner(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    event: HttpRefusalAudit<'_>,
    basis: Option<DirectPartyBasis>,
    attachment_slot: Option<&str>,
) -> Result<(), RegistryAuditError> {
    let profile = audit.profile();
    if event.operation_id.is_empty()
        || event.action_id.is_some_and(str::is_empty)
        || !profile_is_keyed(profile)
    {
        return Err(RegistryAuditError::InvalidContext);
    }
    expected
        .validate()
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let key_hasher = profile.key_hasher();
    let principal_reference = event
        .principal
        .map(|principal| {
            principal_pseudonym(
                &key_hasher,
                &expected.activation_id,
                principal,
                event.caller_issuer,
            )
        })
        .transpose()?;
    let record_reference = event
        .target_record
        .map(|record| {
            key_hasher.audit_reference_hash("breg-record-v1", &expected.activation_id, record)
        })
        .transpose()
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let mut record = serde_json::Map::from_iter([
        ("phase".to_owned(), Value::String("refusal".to_owned())),
        (
            "method".to_owned(),
            Value::String(event.method.name().to_owned()),
        ),
        (
            "operationId".to_owned(),
            Value::String(event.operation_id.to_owned()),
        ),
        (
            "requestId".to_owned(),
            Value::String(event.correlation.request_id().to_string()),
        ),
        (
            "traceId".to_owned(),
            Value::String(event.correlation.trace_id().as_str().to_owned()),
        ),
        (
            "activationId".to_owned(),
            Value::String(expected.activation_id.clone()),
        ),
        (
            "purposePresent".to_owned(),
            Value::Bool(event.purpose_present),
        ),
    ]);
    record.extend(RequestAuditContext::fields(
        event.context.as_ref(),
        profile,
        &expected.activation_id,
        event.operation_id,
        Some(false),
    )?);
    if let Some(reason) = event.refusal_reason {
        record.insert(
            "refusalReason".to_owned(),
            Value::String(reason.as_str().to_owned()),
        );
    }
    if let Some(slot_id) = attachment_slot {
        record.insert(
            "attachment".to_owned(),
            serde_json::json!({"slotId": slot_id}),
        );
    }
    if let Some(selected_access_profile) = event.selected_access_profile {
        record.insert(
            "selectedAccessProfile".to_owned(),
            Value::String(selected_access_profile.to_owned()),
        );
    }
    if let Some(principal_reference) = principal_reference {
        record.insert(
            "principalReference".to_owned(),
            Value::String(principal_reference),
        );
    }
    if let Some(record_reference) = record_reference {
        record.insert(
            "recordReference".to_owned(),
            Value::String(record_reference),
        );
    }
    if let Some(action_id) = event.action_id {
        record.insert("actionId".to_owned(), Value::String(action_id.to_owned()));
    }
    if let Some(party) = event.acting_for {
        insert_party(
            &mut record,
            event.context.as_ref(),
            party,
            basis.ok_or(RegistryAuditError::InvalidContext)?,
            &key_hasher,
            &expected.activation_id,
        )?;
    }
    audit
        .append(response_entry(
            event.correlation.request_id().to_string(),
            record,
        ))
        .await
}

/// Whether the profile derives keyed references. Base Registry Engine refuses
/// to audit, and therefore to serve, under an unkeyed development profile.
pub(crate) fn profile_is_keyed(profile: &AuditProfile) -> bool {
    matches!(profile.key_hasher(), AuditKeyHasher::Keyed(_))
}

fn response_entry(correlation: String, record: serde_json::Map<String, Value>) -> AuditEntry {
    AuditEntry::response(AUDIT_SCHEMA, correlation, Value::Object(record))
}

/// The `response` entry of an entity or action outcome. A mutation builds it
/// inside its transaction and appends it after the commit; a read builds it
/// once the result is held and appends it before the result is returned.
pub(crate) fn terminal_entry(
    profile: &AuditProfile,
    terminal: TerminalAudit,
) -> Result<AuditEntry, RegistryAuditError> {
    if !matches!(
        (&terminal.entity_id, &terminal.action_id),
        (Some(_), None) | (None, Some(_))
    ) || terminal.entity_id.as_deref().is_some_and(str::is_empty)
        || terminal.action_id.as_deref().is_some_and(str::is_empty)
    {
        return Err(RegistryAuditError::InvalidContext);
    }
    let correlation = terminal.correlation.request_id().to_string();
    Ok(response_entry(
        correlation,
        terminal_record(terminal, profile)?,
    ))
}

/// Link an action commit or replay to its retained application provenance.
/// The reference is derived by the server, never copied from an HTTP input.
pub(crate) fn action_terminal_entry(
    profile: &AuditProfile,
    terminal: TerminalAudit,
    application_reference: &str,
) -> Result<AuditEntry, RegistryAuditError> {
    let correlation = terminal.correlation.request_id().to_string();
    let record = action_terminal_record(terminal, application_reference, profile)?;
    Ok(response_entry(correlation, record))
}

/// Link a committed batch to its revisions, which keep the same request
/// reference in `registry_internal.registry_revisions.request_reference`.
pub(crate) fn batch_terminal_entry(
    profile: &AuditProfile,
    terminal: TerminalAudit,
    request_reference: &str,
) -> Result<AuditEntry, RegistryAuditError> {
    if terminal.outcome != TerminalAuditOutcome::Committed
        || terminal.action_id.is_some()
        || terminal.entity_id.as_deref().is_none_or(str::is_empty)
        || request_reference.is_empty()
    {
        return Err(RegistryAuditError::InvalidContext);
    }
    let correlation = terminal.correlation.request_id().to_string();
    let mut record = terminal_record(terminal, profile)?;
    record.insert(
        "requestReference".to_owned(),
        Value::String(request_reference.to_owned()),
    );
    Ok(response_entry(correlation, record))
}

fn action_terminal_record(
    terminal: TerminalAudit,
    application_reference: &str,
    profile: &AuditProfile,
) -> Result<serde_json::Map<String, Value>, RegistryAuditError> {
    if terminal.entity_id.is_some()
        || terminal.action_id.as_deref().is_none_or(|id| id.is_empty())
        || !matches!(
            terminal.outcome,
            TerminalAuditOutcome::Committed | TerminalAuditOutcome::Replayed
        )
        || application_reference.is_empty()
        || application_reference.len() > 512
    {
        return Err(RegistryAuditError::InvalidContext);
    }
    let mut record = terminal_record(terminal, profile)?;
    record.insert(
        "applicationReference".to_owned(),
        Value::String(application_reference.to_owned()),
    );
    Ok(record)
}

/// The entry of one hook delivery transition. The attempt is the `request`
/// entry of one delivery attempt; its terminal outcome and an operator replay
/// or discard are `response` entries. The correlation is the attempt
/// identity: the keyed event and delivery references, the generation, and the
/// attempt number. The shared delivery core owns the record shape and the
/// request or response filing; this adds the keyed references.
pub(crate) fn hook_entry(
    profile: &AuditProfile,
    record: &DeliveryAuditRecord<'_>,
) -> Result<AuditEntry, RegistryAuditError> {
    if !record.has_valid_shape() || !profile_is_keyed(profile) {
        return Err(RegistryAuditError::InvalidContext);
    }
    let key_hasher = profile.key_hasher();
    let event_reference = key_hasher
        .audit_reference_hash(
            HOOK_EVENT_REFERENCE_DOMAIN,
            record.package_revision,
            &record.event_id.to_string(),
        )
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let delivery_reference = key_hasher
        .audit_reference_hash(
            HOOK_DELIVERY_REFERENCE_DOMAIN,
            record.package_revision,
            record.compiled_delivery_id,
        )
        .map_err(|_| RegistryAuditError::InvalidContext)?;
    let correlation_base = format!(
        "{event_reference}.{delivery_reference}.{}.{}",
        record.generation, record.attempt
    );
    let fields = serde_json::Map::from_iter([
        (
            "activationId".to_owned(),
            Value::String(record.package_revision.to_owned()),
        ),
        ("eventReference".to_owned(), Value::String(event_reference)),
        (
            "deliveryReference".to_owned(),
            Value::String(delivery_reference),
        ),
    ]);
    hook_audit_entry(
        HOOK_AUDIT_SCHEMA,
        HOOK_AUDIT_EVENT,
        &correlation_base,
        fields,
        record,
    )
    .map_err(|_| RegistryAuditError::InvalidContext)
}

fn terminal_record(
    terminal: TerminalAudit,
    profile: &AuditProfile,
) -> Result<serde_json::Map<String, Value>, RegistryAuditError> {
    let key_hasher = profile.key_hasher();
    let memberships =
        if terminal.outcome != TerminalAuditOutcome::Refused && !terminal.memberships.is_empty() {
            let mut rows = terminal.memberships;
            rows.sort();
            rows.dedup();
            let projected = rows
                .into_iter()
                .map(|row| {
                    membership_record(
                        &key_hasher,
                        &terminal.package_revision,
                        &row.record_type,
                        row.record_id,
                        row.record_revision,
                    )
                })
                .collect::<Result<Vec<_>, RegistryAuditError>>()?;
            Some(Value::Array(projected))
        } else {
            None
        };
    let mut context = RequestAuditContext::fields(
        terminal.context.as_ref(),
        profile,
        &terminal.package_revision,
        &terminal.operation_id,
        Some(terminal.outcome != TerminalAuditOutcome::Refused),
    )?;
    if let Some(party) = terminal.acting_for {
        insert_party(
            &mut context,
            terminal.context.as_ref(),
            party,
            DirectPartyBasis::from_context(terminal.context.as_ref()),
            &key_hasher,
            &terminal.package_revision,
        )?;
    }
    let mut record = serde_json::Map::from_iter([
        ("phase".to_owned(), Value::String("terminal".to_owned())),
        (
            "outcome".to_owned(),
            Value::String(
                match terminal.outcome {
                    TerminalAuditOutcome::Committed => "committed",
                    TerminalAuditOutcome::Replayed => "replayed",
                    TerminalAuditOutcome::Returned => "returned",
                    TerminalAuditOutcome::Empty => "empty",
                    TerminalAuditOutcome::Unresolved => "unresolved",
                    TerminalAuditOutcome::Refused => "refused",
                }
                .to_owned(),
            ),
        ),
        (
            "method".to_owned(),
            Value::String(method_name(terminal.method).to_owned()),
        ),
        (
            "operationId".to_owned(),
            Value::String(terminal.operation_id),
        ),
        (
            "requestId".to_owned(),
            Value::String(terminal.correlation.request_id().to_string()),
        ),
        (
            "traceId".to_owned(),
            Value::String(terminal.correlation.trace_id().as_str().to_owned()),
        ),
        (
            "activationId".to_owned(),
            Value::String(terminal.package_revision),
        ),
        (
            "selectedAccessProfile".to_owned(),
            Value::String(terminal.selected_access_profile),
        ),
        (
            "purposePresent".to_owned(),
            Value::Bool(terminal.purpose_present),
        ),
    ]);
    record.extend(context);
    if let Some(entity_id) = terminal.entity_id {
        record.insert("entityId".to_owned(), Value::String(entity_id));
    }
    if let Some(action_id) = terminal.action_id {
        record.insert("actionId".to_owned(), Value::String(action_id));
    }
    if let Some(principal_reference) = terminal.principal_reference {
        record.insert(
            "principalReference".to_owned(),
            Value::String(principal_reference),
        );
    }
    if let Some(record_reference) = terminal.record_reference {
        record.insert(
            "recordReference".to_owned(),
            Value::String(record_reference),
        );
    }
    if let Some(record_revision) = terminal.record_revision {
        record.insert("recordRevision".to_owned(), json!(record_revision));
    }
    if let Some(result_count) = terminal.result_count {
        record.insert("resultCount".to_owned(), json!(result_count));
    }
    if let Some(field_set_reference) = terminal.field_set_reference {
        record.insert(
            "fieldSetReference".to_owned(),
            Value::String(field_set_reference),
        );
    }
    if let Some(memberships) = memberships {
        record.insert("memberships".to_owned(), memberships);
    }
    if terminal.outcome != TerminalAuditOutcome::Refused {
        if let Some(hierarchy_move) = terminal.hierarchy_move {
            record.insert(
                "hierarchyMove".to_owned(),
                serde_json::to_value(hierarchy_move)
                    .map_err(|_| RegistryAuditError::InvalidContext)?,
            );
        }
    }
    Ok(record)
}

pub(crate) struct ReadTerminalAudit {
    pub terminal: TerminalAudit,
    pub query_reference: Option<String>,
    pub row_boundary_reference: Option<String>,
}

pub(crate) fn read_terminal_entry(
    profile: &AuditProfile,
    read_terminal: ReadTerminalAudit,
) -> Result<AuditEntry, RegistryAuditError> {
    let correlation = read_terminal.terminal.correlation.request_id().to_string();
    let mut terminal = terminal_record(read_terminal.terminal, profile)?;
    if let Some(query_reference) = read_terminal.query_reference {
        terminal.insert("queryReference".to_owned(), Value::String(query_reference));
    }
    if let Some(row_boundary_reference) = read_terminal.row_boundary_reference {
        terminal.insert(
            "rowBoundaryReference".to_owned(),
            Value::String(row_boundary_reference),
        );
    }
    Ok(response_entry(correlation, terminal))
}

/// Name why a refusal happened, when the caller has a closed-vocabulary term
/// for it. The audit entry stays minimized: the term is fixed by the code
/// that raised the refusal and carries no request or record value.
fn insert_refusal_reason(record: &mut Value, reason: Option<&str>) {
    let Some(reason) = reason else {
        return;
    };
    if let Some(object) = record.as_object_mut() {
        object.insert("refusalReason".to_owned(), Value::String(reason.to_owned()));
    }
}

fn method_name(method: HttpMethod) -> &'static str {
    match method {
        HttpMethod::Delete => "DELETE",
        HttpMethod::Get => "GET",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Post => "POST",
    }
}

/// In-memory audit destinations for tests: a capture that records every
/// accepted entry and can be told to refuse appends from a chosen point.
#[cfg(any(test, feature = "postgres-test"))]
#[doc(hidden)]
pub mod test_support {
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    use registry_platform_audit::{AuditProfile, AuditWriter};
    use serde_json::Value;

    use super::RegistryAudit;

    #[derive(Default)]
    struct CaptureState {
        bytes: Vec<u8>,
        /// Entries still accepted before every later append fails. `None`
        /// accepts every entry.
        remaining: Option<usize>,
        /// The envelope schema and record phase of the first entry refused
        /// regardless of `remaining`.
        refuse: Option<(String, String)>,
        /// Number of configured schema/phase refusals actually reached. Tests
        /// use this to prove a protected operation attempted its audit gate
        /// before a deliberately denied database read.
        matched_refusals: usize,
        /// Every writer recording here, so a read can wait for the entries
        /// they write when a request handle is dropped.
        writers: Vec<AuditWriter>,
    }

    /// The entries one [`RegistryAudit`] accepted, in append order.
    #[derive(Clone, Default)]
    pub struct AuditCapture(Arc<Mutex<CaptureState>>);

    struct CaptureSink(Arc<Mutex<CaptureState>>);

    impl Write for CaptureSink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut state = self.0.lock().expect("audit capture lock");
            let lines = bytes.iter().filter(|byte| **byte == b'\n').count();
            if let Some((schema, phase)) = &state.refuse {
                let refused = bytes
                    .split(|byte| *byte == b'\n')
                    .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
                    .any(|entry| entry["schema"] == *schema && entry["record"]["phase"] == *phase);
                if refused {
                    state.refuse = None;
                    state.remaining = Some(0);
                    state.matched_refusals += 1;
                    return Err(io::Error::other("audit capture refuses this entry"));
                }
            }
            match state.remaining {
                Some(remaining) if remaining < lines.max(1) => {
                    state.remaining = Some(0);
                    Err(io::Error::other("audit capture refuses this entry"))
                }
                Some(remaining) => {
                    state.remaining = Some(remaining - lines);
                    state.bytes.extend_from_slice(bytes);
                    Ok(bytes.len())
                }
                None => {
                    state.bytes.extend_from_slice(bytes);
                    Ok(bytes.len())
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl AuditCapture {
        /// Every accepted entry, parsed.
        #[must_use]
        pub fn entries(&self) -> Vec<Value> {
            let writers = self.0.lock().expect("audit capture lock").writers.clone();
            for writer in &writers {
                writer.wait_for_detached_entries();
            }
            let state = self.0.lock().expect("audit capture lock");
            String::from_utf8(state.bytes.clone())
                .expect("audit lines are UTF-8")
                .lines()
                .map(|line| serde_json::from_str(line).expect("audit line is JSON"))
                .collect()
        }

        /// Accept `accepted` more entries, then refuse every later append.
        /// The writer stops at its first refused append, as it does when a
        /// real destination fails.
        pub fn fail_after(&self, accepted: usize) {
            self.0.lock().expect("audit capture lock").remaining = Some(accepted);
        }

        /// Accept every later entry again. A writer that already refused an
        /// append stays failed; only a writer opened afterwards appends.
        pub fn restore(&self) {
            let mut state = self.0.lock().expect("audit capture lock");
            state.remaining = None;
            state.refuse = None;
        }

        /// Accept entries until the first one carrying envelope `schema` and
        /// record `phase`, then refuse it and every later append.
        pub fn fail_on(&self, schema: &str, phase: &str) {
            self.0.lock().expect("audit capture lock").refuse =
                Some((schema.to_owned(), phase.to_owned()));
        }

        /// Configured schema/phase refusals the capture actually reached.
        #[must_use]
        pub fn matched_refusal_count(&self) -> usize {
            self.0.lock().expect("audit capture lock").matched_refusals
        }

        /// Another [`RegistryAudit`] recording into this capture, as a second
        /// process appending to the same destination would.
        #[must_use]
        pub fn audit(&self, profile: AuditProfile) -> RegistryAudit {
            let writer = AuditWriter::from_line_sink(
                Box::new(CaptureSink(Arc::clone(&self.0))),
                registry_platform_config::Posture::Production,
            );
            self.0
                .lock()
                .expect("audit capture lock")
                .writers
                .push(writer.clone());
            RegistryAudit::new(profile, writer)
        }
    }

    /// A [`RegistryAudit`] whose writer records to memory.
    #[must_use]
    pub fn capturing(profile: AuditProfile) -> (RegistryAudit, AuditCapture) {
        let capture = AuditCapture::default();
        (capture.audit(profile), capture)
    }
}

#[cfg(test)]
mod action_terminal_tests {
    use super::*;

    fn profile() -> AuditProfile {
        AuditProfile::production_from_secret_bytes(vec![9; 32].into()).unwrap()
    }

    fn terminal(outcome: TerminalAuditOutcome) -> TerminalAudit {
        TerminalAudit {
            context: None,
            outcome,
            method: HttpMethod::Post,
            operation_id: "actions.register.invoke".to_owned(),
            entity_id: None,
            action_id: Some("register".to_owned()),
            package_revision: "package-revision".to_owned(),
            selected_access_profile: "registrar".to_owned(),
            purpose_present: true,
            principal_reference: Some("protected-principal".to_owned()),
            record_reference: None,
            record_revision: None,
            result_count: Some(0),
            field_set_reference: None,
            acting_for: None,
            memberships: Vec::new(),
            hierarchy_move: None,
            correlation: RequestCorrelation::breg_created(),
        }
    }

    #[tokio::test]
    async fn stated_proposal_audit_preserves_the_service_and_projects_only_admitted_fields() {
        let party = Uuid::new_v4();
        let binding = crate::idempotency::PartyBinding::stated(party, "subject");
        let mut context = RequestAuditContext::client_only("client");
        context.stated = Some(Box::new(StatedAttribution {
            actor: binding.stated_actor().unwrap().into(),
            source_label: Some("start".into()),
        }));
        let claims = ActionClaimContext::new(
            "register".into(),
            "service".into(),
            "registrar".into(),
            None,
            Default::default(),
        )
        .unwrap()
        .with_party_binding(Some(binding))
        .with_audit_context(Some(context.clone()));
        let identity = ExpectedRegistryIdentity {
            package_id: "test".into(),
            database_id: "test".into(),
            package_digest: "package-digest".into(),
            activation_id: Uuid::new_v4().to_string(),
            schema_fingerprint: "schema-fingerprint".into(),
        };
        let (audit, _) = test_support::capturing(profile());
        let scope = &identity.activation_id;
        let hasher = audit.profile().key_hasher();
        let reference =
            |class: &str, value: &str| hasher.audit_reference_hash(class, scope, value).unwrap();
        let correlation = RequestCorrelation::breg_created();
        let event = |kind| PreIoAudit {
            kind,
            method: HttpMethod::Post,
            operation_id: "proposals.register.start",
            target_record: None,
            refusal_reason: None,
            correlation: &correlation,
        };
        let mut expected = json!({
            "phase": "attempt", "method": "POST", "operationId": "proposals.register.start",
            "requestId": correlation.request_id().to_string(), "traceId": correlation.trace_id().as_str(),
            "activationId": scope, "actionId": "register", "basis": "service-stated",
            "clientReference": reference("breg-client-v1", "client"),
        });
        let mut unfinished = expected.clone();
        unfinished["phase"] = json!("unfinished");
        expected["selectedAccessProfile"] = json!("registrar");
        expected["purposePresent"] = json!(false);
        expected["principalReference"] = json!(reference("breg-principal-v1", "service"));
        expected["actingForReference"] =
            json!(acting_for_reference(&hasher, scope, party).unwrap());
        expected["actorReference"] = json!(reference("breg-actor-v1", "subject"));
        expected["sourceLabel"] = json!("start");
        let project =
            |kind| proposal_pre_io_record(&audit, &identity, &claims, &event(kind)).unwrap();
        let attempt = project(PreIoAuditKind::Attempt);
        assert!(attempt["basis"] == "service-stated");
        assert!(attempt == expected);
        assert!(unfinished_record(&attempt) == unfinished);
        expected["phase"] = json!("refusal");
        assert!(project(PreIoAuditKind::Refusal) == expected);

        expected["phase"] = json!("terminal");
        expected["resultCount"] = json!(0);
        let membership = Uuid::new_v4();
        for (outcome, name) in [
            (TerminalAuditOutcome::Refused, "refused"),
            (TerminalAuditOutcome::Replayed, "replayed"),
            (TerminalAuditOutcome::Committed, "committed"),
        ] {
            let mut item = terminal(outcome);
            item.context = Some(context.clone());
            item.correlation = correlation.clone();
            item.operation_id = "proposals.register.start".into();
            item.package_revision = scope.clone();
            item.purpose_present = false;
            item.principal_reference = Some(reference("breg-principal-v1", "service"));
            item.acting_for = Some(party);
            if outcome != TerminalAuditOutcome::Replayed {
                item.memberships.push(AuditedMembershipRow {
                    record_type: "membership".into(),
                    record_id: membership,
                    record_revision: 1,
                });
            }
            if outcome == TerminalAuditOutcome::Committed {
                expected["memberships"] = json!([{
                    "recordType": "membership", "recordRevision": 1,
                    "recordReference": reference("breg-record-v1", &membership.to_string()),
                }]);
            }
            expected["outcome"] = json!(name);
            assert!(
                terminal_entry(audit.profile(), item).unwrap().record() == &expected,
                "{name}"
            );
        }
    }

    #[test]
    fn action_commit_and_replay_audits_retain_application_without_response_or_record_data() {
        for outcome in [
            TerminalAuditOutcome::Committed,
            TerminalAuditOutcome::Replayed,
        ] {
            let record =
                action_terminal_record(terminal(outcome), "protected-application", &profile())
                    .expect("action terminal has protected application provenance");
            assert_eq!(record["applicationReference"], "protected-application");
            assert_eq!(record["actionId"], "register");
            assert_eq!(record["resultCount"], 0);
            for excluded in ["response", "input", "recordId", "entityId", "applicationId"] {
                assert!(!record.contains_key(excluded));
            }
        }
    }

    #[test]
    fn only_a_committed_batch_entry_names_its_request() {
        let batch = |outcome| TerminalAudit {
            entity_id: Some("item".to_owned()),
            action_id: None,
            ..terminal(outcome)
        };
        let entry = batch_terminal_entry(
            &profile(),
            batch(TerminalAuditOutcome::Committed),
            "protected-request",
        )
        .expect("a committed batch names its request");
        assert_eq!(entry.record()["requestReference"], "protected-request");
        assert!(entry.record().get("recordReference").is_none());
        for refused in [
            (batch(TerminalAuditOutcome::Refused), "protected-request"),
            (batch(TerminalAuditOutcome::Replayed), "protected-request"),
            (batch(TerminalAuditOutcome::Committed), ""),
            (
                terminal(TerminalAuditOutcome::Committed),
                "protected-request",
            ),
        ] {
            assert!(batch_terminal_entry(&profile(), refused.0, refused.1).is_err());
        }
    }

    #[test]
    fn action_application_audit_rejects_entity_or_uncommitted_context() {
        let mut entity = terminal(TerminalAuditOutcome::Committed);
        entity.entity_id = Some("item".to_owned());
        assert_eq!(
            action_terminal_record(entity, "protected-application", &profile()),
            Err(RegistryAuditError::InvalidContext)
        );
        assert_eq!(
            action_terminal_record(
                terminal(TerminalAuditOutcome::Returned),
                "protected-application",
                &profile()
            ),
            Err(RegistryAuditError::InvalidContext)
        );
        assert_eq!(
            action_terminal_record(terminal(TerminalAuditOutcome::Committed), "", &profile()),
            Err(RegistryAuditError::InvalidContext)
        );
    }

    #[test]
    fn terminal_entry_is_a_response_correlated_by_the_request_id_without_a_record_schema() {
        let outcome = terminal(TerminalAuditOutcome::Committed);
        let request_id = outcome.correlation.request_id().to_string();
        let entry = action_terminal_entry(&profile(), outcome, "protected-application")
            .expect("action terminal entry");
        assert_eq!(entry.schema(), AUDIT_SCHEMA);
        assert_eq!(entry.phase(), registry_platform_audit::AuditPhase::Response);
        assert_eq!(entry.correlation(), request_id);
        assert!(entry.record().get("schema").is_none());
        assert_eq!(entry.record()["phase"], "terminal");
        assert_eq!(entry.record()["outcome"], "committed");
    }

    #[test]
    fn hook_attempt_and_terminal_share_the_attempt_identity() {
        use registry_platform_hooks::delivery::{
            DeliveryAuditDisposition as D, DeliveryAuditOutcome as O, DeliveryAuditPhase as P,
        };
        let event_id = Uuid::new_v4();
        let event = |phase, outcome, disposition| DeliveryAuditRecord {
            event_id,
            compiled_delivery_id: "delivery",
            package_revision: "package-revision",
            generation: 1,
            attempt: 2,
            phase,
            outcome,
            disposition,
        };
        let attempt = hook_entry(&profile(), &event(P::Attempt, O::AttemptStarted, D::Leased))
            .expect("attempt entry");
        let terminal = hook_entry(&profile(), &event(P::Terminal, O::Delivered, D::Delivered))
            .expect("terminal entry");
        assert_eq!(
            attempt.phase(),
            registry_platform_audit::AuditPhase::Request
        );
        assert_eq!(
            terminal.phase(),
            registry_platform_audit::AuditPhase::Response
        );
        assert_eq!(attempt.correlation(), terminal.correlation());
        assert_eq!(attempt.schema(), HOOK_AUDIT_SCHEMA);
        assert_eq!(attempt.record()["event"], HOOK_AUDIT_EVENT);
        assert_eq!(attempt.record()["activationId"], "package-revision");
        assert!(!attempt.correlation().contains(&event_id.to_string()));
        assert!(!attempt.correlation().contains("delivery."));
    }

    #[test]
    fn hook_discard_is_answered_under_a_phase_scoped_identity() {
        use registry_platform_hooks::delivery::{
            DeliveryAuditDisposition as D, DeliveryAuditOutcome as O, DeliveryAuditPhase as P,
        };
        let event_id = Uuid::new_v4();
        let event = |phase, outcome, disposition| DeliveryAuditRecord {
            event_id,
            compiled_delivery_id: "delivery",
            package_revision: "package-revision",
            generation: 2,
            attempt: 1,
            phase,
            outcome,
            disposition,
        };
        let request = hook_entry(
            &profile(),
            &event(P::Discard, O::DiscardRequested, D::DiscardPending),
        )
        .expect("discard request entry");
        let response = hook_entry(
            &profile(),
            &event(P::Discard, O::DiscardCommitted, D::Discarded),
        )
        .expect("discard response entry");
        let delivery_attempt =
            hook_entry(&profile(), &event(P::Attempt, O::AttemptStarted, D::Leased))
                .expect("delivery attempt entry");

        assert_eq!(request.correlation(), response.correlation());
        assert!(request.correlation().ends_with(".discard"));
        assert_ne!(request.correlation(), delivery_attempt.correlation());
    }

    #[test]
    fn an_interrupted_hook_terminal_of_unknown_fate_is_recorded_only_as_unknown() {
        use registry_platform_hooks::delivery::{
            DeliveryAuditDisposition as D, DeliveryAuditOutcome as O, DeliveryAuditPhase as P,
        };
        let event = |outcome, disposition| DeliveryAuditRecord {
            event_id: Uuid::new_v4(),
            compiled_delivery_id: "delivery",
            package_revision: "package-revision",
            generation: 1,
            attempt: 1,
            phase: P::Terminal,
            outcome,
            disposition,
        };
        let entry = hook_entry(&profile(), &event(O::WorkerInterrupted, D::Unknown))
            .expect("interrupted terminal of unknown fate");
        assert_eq!(entry.record()["disposition"], "unknown");
        // Only an interruption may leave the disposition unknown.
        assert_eq!(
            hook_entry(&profile(), &event(O::Delivered, D::Unknown)).err(),
            Some(RegistryAuditError::InvalidContext)
        );
    }

    #[test]
    fn a_hook_entry_is_refused_under_an_unkeyed_profile() {
        use registry_platform_hooks::delivery::{
            DeliveryAuditDisposition as D, DeliveryAuditOutcome as O, DeliveryAuditPhase as P,
        };
        let record = DeliveryAuditRecord {
            event_id: Uuid::new_v4(),
            compiled_delivery_id: "delivery",
            package_revision: "package-revision",
            generation: 1,
            attempt: 1,
            phase: P::Attempt,
            outcome: O::AttemptStarted,
            disposition: D::Leased,
        };
        assert_eq!(
            hook_entry(&AuditProfile::unkeyed_dev_only(), &record).err(),
            Some(RegistryAuditError::InvalidContext)
        );
    }

    #[test]
    fn unkeyed_profile_is_refused_by_the_key_hasher_check_alone() {
        assert!(profile_is_keyed(&profile()));
        assert!(!profile_is_keyed(&AuditProfile::unkeyed_dev_only()));
    }

    #[tokio::test]
    async fn capture_refuses_appends_after_its_budget_and_the_writer_stays_stopped() {
        let (audit, capture) = test_support::capturing(profile());
        capture.fail_after(1);
        let entry = || {
            registry_platform_audit::AuditEntry::request(
                AUDIT_SCHEMA,
                "c",
                json!({"phase": "attempt"}),
            )
        };
        assert_eq!(audit.append(entry()).await, Ok(()));
        assert_eq!(
            audit.append(entry()).await,
            Err(RegistryAuditError::Unavailable)
        );
        assert_eq!(
            audit.append(entry()).await,
            Err(RegistryAuditError::Unavailable)
        );
        assert_eq!(capture.entries().len(), 1);
    }
}

#[cfg(test)]
pub(crate) mod direct_call_context_tests {
    use std::sync::Arc;

    use axum::{body::Body, http::Request, middleware, Extension, Router};
    use registry_platform_audit::{
        derive_acting_for_reference, derive_client_pseudonym, derive_principal_pseudonym,
    };
    use registry_platform_oidc::{
        call_context::{
            ActingForContext, CallContextCall, CallContextFunction, CallContextPerson,
            CallContextService, CallContextSigner, CallContextSigningInput, CallContextVerifier,
            RunCorrelation, ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
        },
        JwksFetcher, JwksFetcherConfig,
    };
    use registry_platform_testing::{
        access_token_test_key, assert_json_absent_strings, fixtures, jwks_from_private_jwk,
        oidc_verifier_config, sign_ed25519_compact_jwt_with_key,
    };
    use tower::ServiceExt as _;

    use super::*;
    use crate::api::{AuthorizedRequestContext, VerifiedRequestClaims};
    use crate::auth::{authenticate_request, AuthorityClaimConfig, RegistryAuthenticator};

    const ISSUER: &str = "https://issuer.example.test";
    const REGISTER: &str = "urn:register";
    const SUBJECT: &str = "synthetic-guardian";
    const CLIENT: &str = "synthetic-portal";
    const CALLER: &str = "synthetic-runner";
    const PARTY: &str = "00000000-0000-4000-8000-0000000000bb";

    fn person() -> CallContextPerson {
        CallContextPerson {
            sign_in_issuer: ISSUER.to_owned(),
            subject: SUBJECT.to_owned(),
            sign_in: "citizen".to_owned(),
        }
    }

    fn call_context_keys() -> (CallContextSigner, CallContextVerifier) {
        let signer = CallContextSigner::from_private_jwk(
            "https://session.example.test",
            access_token_test_key(jsonwebtoken::Algorithm::ES256),
        )
        .unwrap();
        let jwks = serde_json::to_vec(&json!({"keys": [signer.public_jwk()]})).unwrap();
        let verifier = CallContextVerifier::from_jwks_bytes(signer.trust_domain(), &jwks).unwrap();
        (signer, verifier)
    }

    // Take only the claims the authentication layer passes to a handler. The
    // audit must not depend on reading the token again or trusting its header.
    async fn read_audit(
        call: Option<CallContextCall>,
        client: Option<&str>,
        party_basis: Option<&str>,
        with_verifier: bool,
    ) -> (Option<Value>, AuditKeyHasher) {
        let mut project = crate::parse_project_yaml(include_bytes!(
            "../../../products/breg/examples/guardian-for-child/registry.yaml"
        ))
        .unwrap();
        let service = matches!(call, Some(CallContextCall::ServiceFunction { .. }));
        let profile = project
            .access_profiles
            .iter_mut()
            .find(|p| p.id == "guardian")
            .unwrap();
        profile
            .permissions
            .entities
            .iter_mut()
            .find(|p| p.entity == "enrolment")
            .unwrap()
            .operations
            .insert(crate::contract::Operation::Snapshot);
        if service {
            profile.actor_kind = Some(crate::contract::ActorKindSource::Service);
        }
        let registry =
            crate::compile_project(&project, &[], crate::CompileProfile::Production).unwrap();
        let (key, _) = fixtures::ed25519_pair();
        let keys = JwksFetcher::new_static(
            serde_json::from_value(jwks_from_private_jwk(&key)).unwrap(),
            JwksFetcherConfig::defaults(),
        );
        let (signer, verifier) = call_context_keys();
        let mut config = oidc_verifier_config(ISSUER.to_owned(), vec![REGISTER.to_owned()]);
        config.allowed_clients = client.into_iter().map(str::to_owned).collect();
        let auth = RegistryAuthenticator::new(
            &registry,
            config,
            Arc::new(keys),
            AuthorityClaimConfig::new("sub", None),
        )
        .unwrap()
        .with_call_context_verifier(with_verifier.then_some(verifier));
        let app = Router::new()
            .fallback(
                |bearer: Extension<crate::auth::VerifiedBearer>,
                 claims: Extension<VerifiedRequestClaims>| async move {
                    (bearer, claims)
                },
            )
            .layer(middleware::from_fn_with_state(
                Arc::new(auth),
                authenticate_request,
            ));
        let now = chrono::Utc::now().timestamp();
        let mut token = json!({
            "iss": ISSUER, "aud": REGISTER, "sub": SUBJECT,
            "registry_actor_kind": if service { "service" } else { "human" },
            "scope": "registry:guardianship:act",
            "iat": now, "exp": now + 300
        });
        if let Some(client) = client {
            token["client_id"] = json!(client);
        }
        let bearer =
            sign_ed25519_compact_jwt_with_key(&key, "JWT", key.kid.as_deref().unwrap(), token);
        let mut request = Request::builder().header("authorization", format!("Bearer {bearer}"));
        let mut forbidden = vec![ISSUER, SUBJECT, CLIENT, CALLER, PARTY, &bearer];
        if party_basis.is_some() {
            request = request.header(ACTING_FOR_HEADER, PARTY);
        }
        let signed;
        if let Some(call) = call {
            let input = CallContextSigningInput {
                call_id: "guardian-read".to_owned(),
                audience: REGISTER.to_owned(),
                call,
            };
            signed = signer.sign(&input, &bearer, 60).await.unwrap();
            request = request.header(TXN_TOKEN_HEADER, signed.as_str());
            forbidden.push(signed.as_str());
        }
        let request = request.body(Body::empty()).unwrap();
        let party = crate::acting_for::parse_acting_for_header(request.headers()).unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert!(response.status().is_success());
        let verified = response
            .extensions()
            .get::<VerifiedRequestClaims>()
            .unwrap();
        let verified_bearer = response
            .extensions()
            .get::<crate::auth::VerifiedBearer>()
            .unwrap();
        assert!(verified.principal() == Some(SUBJECT));
        assert!(verified.requester_client() == client);
        assert!(verified.caller_issuer().is_none());
        let entity = &registry.entities()["person"];
        let boundaries =
            crate::api::authorize_profile_claims(&entity.access_profiles["guardian"], verified)
                .unwrap();
        assert!(boundaries.is_empty());
        if party.is_some() {
            crate::acting_for::check_acting_for_applicable(
                &registry,
                crate::acting_for::record_target(entity, "guardian"),
                verified.actor_subject().is_some(),
            )
            .unwrap();
        }
        let context = AuthorizedRequestContext::new(
            verified.principal().map(str::to_owned),
            None,
            "guardian".to_owned(),
            boundaries,
        )
        .with_audit_context(verified)
        .with_acting_for(party);
        let claims = ClaimContext::for_compiled(
            &registry,
            "person",
            context.principal().map(str::to_owned),
            context.selected_profile(),
            None,
            vec![],
        )
        .unwrap()
        .with_audit_context(context.audit_context().cloned())
        .with_acting_for(context.acting_for());
        capture_read(
            &claims,
            client,
            party_basis,
            &forbidden,
            Arc::new(registry),
            verified_bearer,
        )
        .await
    }

    pub(crate) fn lazy_pool(timeout: std::time::Duration) -> crate::postgres::RuntimePool {
        use crate::postgres::{ConnectionConfig, PoolBounds};

        let mut config = tokio_postgres::Config::new();
        config.user("test").dbname("test");
        ConnectionConfig::plaintext_config(
            config,
            PoolBounds::new(1, timeout, timeout, timeout).unwrap(),
        )
        .unwrap()
        .build_pool()
        .unwrap()
    }

    // Exercise the HTTP refusal handoffs with the verified claims. The pool is
    // lazy and each refusal must precede any database work.
    pub(crate) fn refusal_service(
        registry: Arc<crate::CompiledRegistry>,
        identity: &ExpectedRegistryIdentity,
        audit: &RegistryAudit,
    ) -> crate::api::HttpService {
        use crate::api::{HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture};
        use crate::postgres::{
            PostgresRecordReadService, PostgresRevisionReadService, PostgresSnapshotReadService,
            RegistryLockKey,
        };
        use std::time::Duration;

        struct Ready;
        impl ReadinessProbe for Ready {
            fn is_ready(&self) -> ServiceFuture<'_, bool> {
                Box::pin(async { true })
            }
        }

        let timeout = Duration::from_secs(1);
        let pool = lazy_pool(timeout);
        let lock = RegistryLockKey::derive(&identity.package_id).unwrap();
        let cursors =
            Arc::new(crate::cursor::CursorCodec::new(vec![7; 32].into(), timeout).unwrap());
        let records = PostgresRecordReadService::new(
            pool.clone(),
            registry.clone(),
            identity.clone(),
            lock,
            timeout,
            audit.clone(),
            cursors.clone(),
        );
        let snapshots = PostgresSnapshotReadService::new(
            pool.clone(),
            registry.clone(),
            identity.clone(),
            lock,
            timeout,
            audit.clone(),
            cursors.clone(),
        );
        let revisions = PostgresRevisionReadService::new(
            pool,
            registry.clone(),
            identity.clone(),
            lock,
            timeout,
            audit.clone(),
        );
        HttpService::new(
            registry,
            ReadRuntimeIdentity {
                package_revision: identity.activation_id.clone(),
                schema_fingerprint: identity.schema_fingerprint.clone(),
            },
            Arc::new(records),
            Arc::new(Ready),
            cursors,
        )
        .with_revisions(Arc::new(revisions))
        .with_snapshots(Arc::new(snapshots))
    }

    async fn check_http_refusals(
        registry: Arc<crate::CompiledRegistry>,
        identity: &ExpectedRegistryIdentity,
        verified_bearer: &crate::auth::VerifiedBearer,
        claims: &ClaimContext,
        expected: &Value,
        forbidden: &[&str],
        profile: &AuditProfile,
    ) {
        let (audit, capture) = test_support::capturing(profile.clone());
        let app = crate::api::router(Arc::new(refusal_service(registry, identity, &audit)));
        let mut paths = vec![
            (format!("/v1/records/enrolments/{PARTY}?accessProfile=guardian&$select=unknown"), 403),
            (format!("/v1/records/enrolments/{PARTY}/revisions/0?accessProfile=guardian"), 404),
            ("/v1/records/enrolments:snapshot?accessProfile=guardian&snapshot=dummy&$select=unknown".to_owned(), 400),
        ];
        if claims.acting_for().is_some() {
            paths.push(("/v1/acting-for/parties".to_owned(), 400));
        }
        for (uri, status) in &paths {
            let mut request = Request::get(uri)
                .extension(verified_bearer.claims().clone())
                .extension(verified_bearer.clone());
            if claims.acting_for().is_some() {
                request = request.header(ACTING_FOR_HEADER, PARTY);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), *status, "{uri}");
        }
        // Mutation refusals reach the same writer with the original audit context.
        record_http_refusal_audit(
            &audit,
            identity,
            HttpRefusalAudit {
                refusal_reason: None,
                context: claims.audit_context().cloned(),
                method: HttpMethod::Patch.into(),
                operation_id: "records.enrolment.patch",
                target_record: Some(PARTY),
                action_id: None,
                principal: claims.principal(),
                caller_issuer: claims.caller_issuer(),
                selected_access_profile: Some(claims.access_profile()),
                purpose_present: false,
                acting_for: claims.acting_for(),
                correlation: &RequestCorrelation::breg_created(),
            },
        )
        .await
        .unwrap();
        let refusals = capture.entries();
        assert_eq!(refusals.len(), paths.len() + 1);
        assert_eq!(refusals[0]["record"]["refusalReason"], "select_overreach");
        for entry in &refusals {
            assert!(assert_json_absent_strings(entry, forbidden).is_ok());
            let record = &entry["record"];
            assert_eq!(entry["phase"], "response");
            assert_eq!(entry["correlation"], record["requestId"]);
            assert_eq!(record["phase"], "refusal");
            assert_eq!(record["principalReference"], expected["principalReference"]);
            for field in ["clientReference", "actingForReference", "basis"] {
                assert_eq!(record.get(field), expected.get(field), "{field}");
            }
            for field in ["callContext", "authorization", "memberships"] {
                assert!(record.get(field).is_none());
            }
        }
    }

    async fn capture_read(
        claims: &ClaimContext,
        client: Option<&str>,
        party_basis: Option<&str>,
        forbidden: &[&str],
        registry: Arc<crate::CompiledRegistry>,
        verified_bearer: &crate::auth::VerifiedBearer,
    ) -> (Option<Value>, AuditKeyHasher) {
        let identity = ExpectedRegistryIdentity {
            package_id: "test".to_owned(),
            database_id: "test".to_owned(),
            package_digest: "package-digest".to_owned(),
            activation_id: Uuid::new_v4().to_string(),
            schema_fingerprint: "schema-fingerprint".to_owned(),
        };
        let (audit, capture) = test_support::capturing(
            AuditProfile::production_from_secret_bytes(vec![9; 32].into()).unwrap(),
        );
        let hasher = audit.profile().key_hasher();
        let correlation = RequestCorrelation::breg_created();
        let event = |kind| PreIoAudit {
            kind,
            method: HttpMethod::Get,
            operation_id: "records.person.get",
            target_record: Some(PARTY),
            refusal_reason: None,
            correlation: &correlation,
        };
        let attempt = begin_pre_io_audit(&audit, &identity, claims, event(PreIoAuditKind::Attempt))
            .await
            .unwrap();
        drop(attempt);
        let entries = capture.entries();
        assert_eq!(entries.len(), 2);
        for entry in &entries {
            assert!(assert_json_absent_strings(entry, forbidden).is_ok());
            assert!(entry["schema"] == "breg-audit/v3");
        }
        assert!(entries[0]["phase"] == "request");
        assert!(entries[1]["phase"] == "response");
        assert!(entries[0]["correlation"] == entries[1]["correlation"]);
        assert!(entries[1]["record"]["phase"] == "unfinished");
        assert!(entries[1]["record"].get("callContext").is_none());
        assert_eq!(
            entries[1]["record"].get("basis"),
            party_basis.map(Value::from).as_ref()
        );
        let record = &entries[0]["record"];
        let scope = &identity.activation_id;
        let principal = principal_pseudonym(&hasher, scope, SUBJECT, None).unwrap();
        let target = hasher
            .audit_reference_hash("breg-record-v1", scope, PARTY)
            .unwrap();
        let mut expected = json!({
            "phase": "attempt", "method": "GET", "operationId": "records.person.get",
            "requestId": correlation.request_id().to_string(), "traceId": correlation.trace_id().as_str(),
            "activationId": scope, "selectedAccessProfile": "guardian", "purposePresent": false,
            "principalReference": principal, "recordReference": target,
        });
        if let Some(client) = client {
            expected["clientReference"] = json!(hasher
                .audit_reference_hash("breg-client-v1", scope, client)
                .unwrap());
        }
        if let Some(basis) = party_basis {
            expected["actingForReference"] =
                json!(acting_for_reference(&hasher, scope, PARTY.parse().unwrap()).unwrap());
            expected["basis"] = json!(basis);
        }
        check_http_refusals(
            registry,
            &identity,
            verified_bearer,
            claims,
            &expected,
            forbidden,
            audit.profile(),
        )
        .await;
        // The same verified claims can also reach the terminal builder or
        // produce a refusal with no preceding attempt.
        let terminal = TerminalAudit {
            context: claims.audit_context().cloned(),
            outcome: TerminalAuditOutcome::Empty,
            method: HttpMethod::Get,
            operation_id: "records.person.get".to_owned(),
            entity_id: Some("person".to_owned()),
            action_id: None,
            package_revision: scope.clone(),
            selected_access_profile: claims.access_profile().to_owned(),
            purpose_present: false,
            principal_reference: Some(principal),
            record_reference: Some(target),
            record_revision: None,
            result_count: Some(0),
            field_set_reference: None,
            acting_for: claims.acting_for(),
            memberships: Vec::new(),
            hierarchy_move: None,
            correlation: correlation.clone(),
        };
        let terminal = terminal_entry(audit.profile(), terminal).unwrap();
        let refusal =
            pre_io_record(&audit, &identity, claims, &event(PreIoAuditKind::Refusal)).unwrap();
        for response in [terminal.record(), &refusal] {
            assert!(assert_json_absent_strings(response, forbidden).is_ok());
            assert!(response.get("callContext").is_none());
            assert_eq!(response.get("basis"), expected.get("basis"));
            assert_eq!(
                response.get("actingForReference"),
                expected.get("actingForReference")
            );
        }
        let mut actual = record.clone();
        let context = actual.as_object_mut().unwrap().remove("callContext");
        if party_basis == Some("person-context") {
            assert!(context.is_some(), "missing signed party context");
        }
        assert!(actual == expected, "unexpected fields in the request audit");
        (context, hasher)
    }

    fn page_party() -> CallContextCall {
        CallContextCall::DirectPageParty {
            person: person(),
            acting_for: ActingForContext {
                register: REGISTER.to_owned(),
                party: PARTY.to_owned(),
            },
        }
    }

    #[tokio::test]
    async fn invalid_direct_call_context_leaves_the_request_record_unchanged() {
        let (signer, verifier) = call_context_keys();
        let input = CallContextSigningInput {
            call_id: "guardian-read".to_owned(),
            audience: REGISTER.to_owned(),
            call: page_party(),
        };
        let signed = signer.sign(&input, "bearer", 60).await.unwrap();
        let mut call = verifier
            .verify_token(signed.as_str(), REGISTER, "bearer")
            .unwrap();
        // Simulate losing the required party after verification of a direct page call.
        call.acting_for = None;
        let mut context = RequestAuditContext::client_only(CLIENT);
        context.call_context = Some(Arc::new(call));
        let profile = AuditProfile::production_from_secret_bytes(vec![9; 32].into()).unwrap();
        let mut record = json!({"phase": "attempt"});
        assert_eq!(
            insert_request_call_context(&mut record, Some(&context), &profile),
            Err(RegistryAuditError::InvalidContext)
        );
        assert_eq!(record, json!({"phase": "attempt"}));
    }

    #[tokio::test]
    async fn signed_party_basis_survives_without_a_matched_client() {
        let (context, _) = read_audit(Some(page_party()), None, Some("person-context"), true).await;
        assert!(context.is_some());
    }

    #[tokio::test]
    async fn audit_records_call_context_with_pseudonyms_only() {
        let (context, hasher) = read_audit(
            Some(page_party()),
            Some(CLIENT),
            Some("person-context"),
            true,
        )
        .await;
        let expected = json!({
            "callerKind": "person", "via": "page", "callId": "guardian-read", "signIn": "citizen",
            "principalPseudonym": derive_principal_pseudonym(&hasher, ISSUER, SUBJECT).unwrap(),
            "actingForRegister": REGISTER,
            "actingForReference": derive_acting_for_reference(&hasher, REGISTER, PARTY).unwrap(),
        });
        assert!(
            context == Some(expected),
            "expected keyed direct party context"
        );
    }

    #[tokio::test]
    async fn bare_party_attempt_with_a_context_key_records_own_token() {
        let (context, _) = read_audit(None, Some(CLIENT), Some("own-token"), true).await;
        assert!(context.is_none());
    }

    #[tokio::test]
    async fn bare_party_without_a_context_key_records_own_token() {
        let (context, _) = read_audit(None, Some(CLIENT), Some("own-token"), false).await;
        assert!(context.is_none());
    }

    #[tokio::test]
    async fn service_function_records_the_callers_pseudonym_roles_and_webhook_run() {
        let digest = format!("sha256:{}", "b".repeat(64));
        let call = CallContextCall::ServiceFunction {
            service: CallContextService::QueuedWebhook {
                client: CALLER.to_owned(),
                caller_role: Some("runner".to_owned()),
                run: RunCorrelation {
                    id: "run-1".to_owned(),
                    step: "lookup".to_owned(),
                    attempt: 2,
                },
                event_id: "event-1".to_owned(),
            },
            function: CallContextFunction {
                function: "read-person".to_owned(),
                service: "portal".to_owned(),
                declaration_digest: digest.clone(),
            },
            service_role: Some("reader".to_owned()),
        };
        let (context, hasher) = read_audit(Some(call), Some(CLIENT), None, true).await;
        let expected = json!({
            "callerKind": "service", "via": "webhook", "callId": "guardian-read",
            "clientPseudonym": derive_client_pseudonym(&hasher, CALLER).unwrap(),
            "function": "read-person", "declarationDigest": digest,
            "callerRole": "runner", "serviceRole": "reader",
            "runId": "run-1", "runStep": "lookup", "runAttempt": 2, "webhookEventId": "event-1",
        });
        assert!(context == Some(expected), "expected keyed service context");
    }

    #[tokio::test]
    async fn call_context_on_request_phase_only_without_a_matched_client() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let call = CallContextCall::PersonFunction {
            person: person(),
            function: CallContextFunction {
                function: "read-person".to_owned(),
                service: "portal".to_owned(),
                declaration_digest: digest.clone(),
            },
            service_role: None,
            acting_for: None,
        };
        let (context, hasher) = read_audit(Some(call), None, None, true).await;
        let expected = json!({
            "callerKind": "person", "via": "page", "callId": "guardian-read", "signIn": "citizen",
            "principalPseudonym": derive_principal_pseudonym(&hasher, ISSUER, SUBJECT).unwrap(),
            "function": "read-person", "declarationDigest": digest,
        });
        assert!(
            context.is_some(),
            "missing signed context without a matched client"
        );
        assert!(
            context == Some(expected),
            "expected keyed function context without a client"
        );
    }

    #[tokio::test]
    async fn absent_context_record_unchanged() {
        let (context, _) = read_audit(None, Some(CLIENT), None, true).await;
        assert!(context.is_none());
    }
}

#[cfg(test)]
mod delegated_actor_audit_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::api::VerifiedRequestClaims;

    const ACTOR: &str = "00000000-0000-4000-8000-0000000000aa";
    const REVISION: &str = "package-revision";

    fn profile() -> AuditProfile {
        AuditProfile::production_from_secret_bytes(vec![9; 32].into()).unwrap()
    }

    fn claims(actor: Option<&str>) -> VerifiedRequestClaims {
        VerifiedRequestClaims::authenticated(
            "sub",
            "citizen-subject",
            BTreeSet::new(),
            Some("citizen-self-service".to_owned()),
            BTreeMap::new(),
        )
        .unwrap()
        .with_contextual_authority(
            Some(registry_platform_oidc::ActorKind::Agent),
            Some("agent-client".to_owned()),
            actor.map(str::to_owned),
            None,
            BTreeMap::new(),
        )
        .unwrap()
    }

    fn terminal(
        context: Option<RequestAuditContext>,
        outcome: TerminalAuditOutcome,
    ) -> TerminalAudit {
        TerminalAudit {
            context,
            outcome,
            method: HttpMethod::Post,
            operation_id: "records.correction-request.create".to_owned(),
            entity_id: Some("correction-request".to_owned()),
            action_id: None,
            package_revision: REVISION.to_owned(),
            selected_access_profile: "standing-agent".to_owned(),
            purpose_present: true,
            principal_reference: None,
            record_reference: None,
            record_revision: Some(1),
            result_count: None,
            field_set_reference: None,
            acting_for: None,
            memberships: Vec::new(),
            hierarchy_move: None,
            correlation: RequestCorrelation::breg_created(),
        }
    }

    #[test]
    fn delegated_actor_is_recorded_as_a_keyed_pseudonym_with_its_kind() {
        let profile = profile();
        let hasher = profile.key_hasher();
        let context = RequestAuditContext::from_claims(&claims(Some(ACTOR)))
            .expect("a verified trusted actor is retained for audit");
        for (outcome, expected) in [
            (TerminalAuditOutcome::Committed, "allowed"),
            (TerminalAuditOutcome::Refused, "denied"),
        ] {
            let record = terminal_record(terminal(Some(context.clone()), outcome), &profile)
                .expect("delegated terminal record");
            let authorization = &record["authorization"];
            assert_eq!(
                authorization["actorPseudonym"],
                hasher
                    .audit_reference_hash("breg-actor-v1", REVISION, ACTOR)
                    .unwrap()
            );
            assert_eq!(
                authorization["principalPseudonym"],
                hasher
                    .audit_reference_hash("breg-principal-v1", REVISION, "citizen-subject")
                    .unwrap()
            );
            assert_eq!(
                authorization["clientPseudonym"],
                hasher
                    .audit_reference_hash("breg-client-v1", REVISION, "agent-client")
                    .unwrap()
            );
            assert_eq!(authorization["actorKind"], "agent");
            assert_eq!(authorization["outcome"], expected);
            for absent in [
                "grantPseudonym",
                "approverPseudonym",
                "sourceIssuer",
                "expiresAt",
                "purpose",
            ] {
                assert!(authorization.get(absent).is_none(), "{absent} is absent");
            }
            let rendered = Value::Object(record).to_string();
            for raw in [
                ACTOR,
                "citizen-subject",
                "agent-client",
                "citizen-self-service",
            ] {
                assert!(!rendered.contains(raw), "audit must not contain {raw}");
            }
        }
    }

    #[test]
    fn direct_token_without_grant_or_actor_records_no_authorization() {
        let record = terminal_record(
            terminal(
                RequestAuditContext::from_claims(&claims(None)),
                TerminalAuditOutcome::Committed,
            ),
            &profile(),
        )
        .expect("direct terminal record");
        assert_eq!(
            record["clientReference"],
            profile()
                .key_hasher()
                .audit_reference_hash("breg-client-v1", REVISION, "agent-client")
                .unwrap()
        );
        assert!(!record.contains_key("authorization"));
    }

    #[test]
    fn no_client_reference_when_the_verifier_did_not_match_a_client() {
        let claims = claims(None)
            .with_contextual_authority(
                Some(registry_platform_oidc::ActorKind::Agent),
                None,
                None,
                None,
                BTreeMap::new(),
            )
            .unwrap();
        let context = RequestAuditContext::from_claims(&claims);
        assert!(context.is_none());
        let record = terminal_record(
            terminal(context, TerminalAuditOutcome::Committed),
            &profile(),
        )
        .expect("terminal record");
        assert!(!record.contains_key("clientReference"));
    }

    /// The authorization member of a committed terminal record for a
    /// delegated caller recorded under `issuer`.
    fn delegated_authorization(issuer: Option<&str>) -> Value {
        let claims = match issuer {
            Some(issuer) => claims(Some(ACTOR))
                .with_caller_issuer(issuer)
                .expect("the test issuer is bounded"),
            None => claims(Some(ACTOR)),
        };
        let context = RequestAuditContext::from_claims(&claims).expect("a delegated caller");
        terminal_record(
            terminal(Some(context), TerminalAuditOutcome::Committed),
            &profile(),
        )
        .expect("delegated terminal record")["authorization"]
            .clone()
    }

    const ACTIVATION: &str = "11111111-1111-4111-8111-111111111111";

    fn identity() -> ExpectedRegistryIdentity {
        ExpectedRegistryIdentity {
            package_id: "test".to_owned(),
            database_id: "test".to_owned(),
            package_digest: "package-digest".to_owned(),
            activation_id: ACTIVATION.to_owned(),
            schema_fingerprint: "schema-fingerprint".to_owned(),
        }
    }

    /// The refusal record a read or revision read writes for `claims`.
    async fn read_refusal_record(claims: &VerifiedRequestClaims) -> Value {
        let (audit, capture) = test_support::capturing(profile());
        record_read_refusal_audit(
            &audit,
            &identity(),
            crate::api::RecordReadRefusal {
                refusal_reason: Some(ReadRefusalReason::ProfileAdmission),
                method: HttpMethod::Get,
                operation_id: "records.person.get".to_owned(),
                target_record: None,
                principal: claims.principal().map(str::to_owned),
                caller_issuer: claims.caller_issuer().map(str::to_owned),
                audit_context: RequestAuditContext::from_claims(claims),
                selected_access_profile: Some("standing-agent".to_owned()),
                purpose_present: false,
                acting_for: None,
                party_basis: None,
                correlation: RequestCorrelation::breg_created(),
            },
        )
        .await
        .expect("read refusal audit");
        let entries = capture.entries();
        assert_eq!(entries.len(), 1);
        entries[0]["record"].clone()
    }

    /// The pre-I/O record of a governed action and of a Proposal operation
    /// for `claims`, under `kind`.
    fn action_resource_records(claims: &VerifiedRequestClaims, kind: PreIoAuditKind) -> [Value; 2] {
        let (audit, _) = test_support::capturing(profile());
        let action = ActionClaimContext::new(
            "register".to_owned(),
            claims.principal().unwrap().to_owned(),
            "standing-agent".to_owned(),
            None,
            Default::default(),
        )
        .unwrap()
        .with_audit_context(RequestAuditContext::from_claims(claims));
        let correlation = RequestCorrelation::breg_created();
        let event = |operation_id| PreIoAudit {
            kind,
            method: HttpMethod::Post,
            operation_id,
            target_record: None,
            refusal_reason: None,
            correlation: &correlation,
        };
        [
            action_pre_io_record(
                &audit,
                &identity(),
                &action,
                &event("actions.register.invoke"),
            )
            .expect("action pre-I/O record"),
            proposal_pre_io_record(
                &audit,
                &identity(),
                &action,
                &event("proposals.register.start"),
            )
            .expect("proposal pre-I/O record"),
        ]
    }

    fn assert_no_raw_caller_values(record: &Value) {
        let rendered = record.to_string();
        for raw in [ACTOR, "citizen-subject", "agent-client"] {
            assert!(!rendered.contains(raw), "audit must not contain {raw}");
        }
    }

    /// Every refusal of a verified delegated token names the actor by its
    /// keyed pseudonym, with outcome denied, and never by its raw subject.
    #[tokio::test]
    async fn refusals_of_a_delegated_caller_name_the_actor_by_pseudonym() {
        let claims = claims(Some(ACTOR));
        let hasher = profile().key_hasher();
        let reference = |class: &str, value: &str| {
            hasher
                .audit_reference_hash(class, ACTIVATION, value)
                .unwrap()
        };
        let read = read_refusal_record(&claims).await;
        let [action, proposal] = action_resource_records(&claims, PreIoAuditKind::Refusal);
        for (name, record) in [
            ("read", &read),
            ("action", &action),
            ("proposal", &proposal),
        ] {
            assert_eq!(record["phase"], "refusal", "{name}");
            let authorization = &record["authorization"];
            assert_eq!(
                authorization["actorPseudonym"],
                reference("breg-actor-v1", ACTOR),
                "{name}: {record}"
            );
            assert_eq!(
                authorization["principalPseudonym"],
                reference("breg-principal-v1", "citizen-subject"),
                "{name}"
            );
            assert_eq!(authorization["actorKind"], "agent", "{name}");
            assert_eq!(authorization["outcome"], "denied", "{name}");
            assert_no_raw_caller_values(record);
        }
        assert_eq!(read["refusalReason"], "profile_admission");
    }

    /// An attempt has no decided outcome: its answering refusal or terminal
    /// record names the actor, so the attempt carries no authorization.
    #[test]
    fn attempts_of_a_delegated_caller_carry_no_authorization() {
        for record in action_resource_records(&claims(Some(ACTOR)), PreIoAuditKind::Attempt) {
            assert_eq!(record["phase"], "attempt");
            assert!(record.get("authorization").is_none(), "{record}");
            assert_no_raw_caller_values(&record);
        }
    }

    /// A direct token with no grant and no actor keeps its refusal records
    /// as they were: a client reference and no authorization member.
    #[tokio::test]
    async fn refusals_of_a_direct_caller_record_no_authorization() {
        let claims = claims(None);
        let client = profile()
            .key_hasher()
            .audit_reference_hash("breg-client-v1", ACTIVATION, "agent-client")
            .unwrap();
        let read = read_refusal_record(&claims).await;
        let [action, proposal] = action_resource_records(&claims, PreIoAuditKind::Refusal);
        for record in [&read, &action, &proposal] {
            assert_eq!(record["phase"], "refusal");
            assert_eq!(record["clientReference"], client);
            assert!(record.get("authorization").is_none(), "{record}");
            assert_no_raw_caller_values(record);
        }
    }

    /// One entry records its callers under no issuer. Two entries record
    /// each caller under its own issuer, so one subject is two pseudonyms,
    /// and neither is the one-entry pseudonym.
    #[test]
    fn one_subject_from_two_issuers_is_two_audit_pseudonyms() {
        let one_entry = delegated_authorization(None);
        let staff = delegated_authorization(Some("https://staff.example"));
        let partner = delegated_authorization(Some("https://partner.example"));
        for member in ["principalPseudonym", "actorPseudonym"] {
            assert_ne!(one_entry[member], staff[member], "{member}");
            assert_ne!(one_entry[member], partner[member], "{member}");
            assert_ne!(staff[member], partner[member], "{member}");
        }
        let hasher = profile().key_hasher();
        assert_eq!(
            staff["principalPseudonym"],
            principal_pseudonym(
                &hasher,
                REVISION,
                "citizen-subject",
                Some("https://staff.example")
            )
            .unwrap()
        );
    }

    #[test]
    fn a_caller_of_the_only_issuer_entry_keeps_the_pseudonyms_it_always_had() {
        let hasher = profile().key_hasher();
        let authorization = delegated_authorization(None);
        assert_eq!(
            authorization["principalPseudonym"],
            hasher
                .audit_reference_hash("breg-principal-v1", REVISION, "citizen-subject")
                .unwrap()
        );
        assert_eq!(
            authorization["actorPseudonym"],
            hasher
                .audit_reference_hash("breg-actor-v1", REVISION, ACTOR)
                .unwrap()
        );
        assert_eq!(
            principal_pseudonym(&hasher, REVISION, "citizen-subject", None).unwrap(),
            hasher
                .audit_reference_hash("breg-principal-v1", REVISION, "citizen-subject")
                .unwrap()
        );
    }

    /// A principal recorded under an issuer is referenced over the canonical
    /// issuer and subject, in a class no principal recorded under no issuer
    /// shares.
    #[test]
    fn a_principal_under_an_issuer_is_referenced_over_the_issuer_and_the_subject() {
        let hasher = profile().key_hasher();
        assert_eq!(
            principal_pseudonym(
                &hasher,
                REVISION,
                "citizen-subject",
                Some("https://partner.example")
            )
            .unwrap(),
            hasher
                .audit_reference_hash(
                    "breg-issuer-principal-v1",
                    REVISION,
                    r#"{"issuer":"https://partner.example","subject":"citizen-subject"}"#,
                )
                .unwrap()
        );
    }

    /// The audit context keeps the authority a caller acted under when no
    /// rule gave the caller a kind, and records it under kind unspecified,
    /// rather than dropping the authorization member.
    #[test]
    fn a_caller_of_unspecified_kind_keeps_its_authority_in_the_audit_record() {
        let claims = claims(Some(ACTOR))
            .with_contextual_authority(
                None,
                Some("agent-client".to_owned()),
                Some(ACTOR.to_owned()),
                None,
                BTreeMap::new(),
            )
            .unwrap();
        let context = RequestAuditContext::from_claims(&claims).expect("a delegated caller");
        let record = terminal_record(
            terminal(Some(context), TerminalAuditOutcome::Refused),
            &profile(),
        )
        .expect("terminal record");
        let authorization = &record["authorization"];
        assert_eq!(authorization["actorKind"], "unspecified", "{record:?}");
        assert_eq!(authorization["outcome"], "denied");
        assert_eq!(
            authorization["actorPseudonym"],
            profile()
                .key_hasher()
                .audit_reference_hash("breg-actor-v1", REVISION, ACTOR)
                .unwrap()
        );
    }

    #[test]
    fn acting_for_terminal_records_reference_and_keeps_memberships_to_committed_writes() {
        let party = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let membership_id = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
        let row = AuditedMembershipRow {
            record_type: "membership".to_owned(),
            record_id: membership_id,
            record_revision: 4,
        };
        let mut committed = terminal(None, TerminalAuditOutcome::Committed);
        committed.acting_for = Some(party);
        committed.memberships = vec![row.clone()];
        let committed_entry = terminal_record(committed, &profile()).expect("committed entry");
        assert_eq!(committed_entry["basis"], "own-token");
        let hasher = profile().key_hasher();
        assert_eq!(
            committed_entry["actingForReference"],
            acting_for_reference(&hasher, REVISION, party).unwrap()
        );
        assert_eq!(
            committed_entry["memberships"],
            json!([{
                "recordType": "membership",
                "recordReference": hasher.audit_reference_hash("breg-record-v1", REVISION, &membership_id.to_string()).unwrap(),
                "recordRevision": 4
            }])
        );
        let serialized = Value::Object(committed_entry).to_string();
        assert!(!serialized.contains(&party.to_string()));
        assert!(!serialized.contains(&membership_id.to_string()));

        let mut refused = terminal(None, TerminalAuditOutcome::Refused);
        refused.acting_for = Some(party);
        refused.memberships = vec![row];
        let refused_entry = terminal_record(refused, &profile()).expect("refused entry");
        assert_eq!(refused_entry["basis"], "own-token");
        assert_eq!(
            refused_entry["actingForReference"],
            acting_for_reference(&hasher, REVISION, party).unwrap()
        );
        assert!(
            refused_entry.get("memberships").is_none(),
            "refusals must never record membership rows: {refused_entry:?}"
        );
    }
}
