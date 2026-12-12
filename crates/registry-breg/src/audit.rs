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
    AuditEntry, AuditKeyHasher, AuditProfile, AuditRequest, AuditWriter,
};
use registry_platform_hooks::delivery::{hook_audit_entry, DeliveryAuditRecord};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::correlation::RequestCorrelation;
use crate::model::HttpMethod;
use crate::postgres::{ActionClaimContext, ClaimContext, ExpectedRegistryIdentity};

/// Schema of request, read, mutation, action, and refusal entries.
pub const AUDIT_SCHEMA: &str = "breg-audit/v3";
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
}

/// Verified client and any contextual authority retained for keyed audit projection.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct RequestAuditContext {
    client: String,
    /// The caller's kind, `None` when no rule settled it, beside the grant or
    /// delegated authority it acted under.
    authorization: Option<(Option<registry_platform_oidc::ActorKind>, AuditedAuthority)>,
    /// The issuer the caller is recorded under, absent where the registry
    /// has one issuer entry. See [`principal_pseudonym`].
    caller_issuer: Option<String>,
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
        let client = claims.requester_client()?.to_owned();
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
            authorization: authority.map(|authority| (claims.actor_kind(), authority)),
            caller_issuer: claims.caller_issuer().map(str::to_owned),
        })
    }

    pub(crate) fn client_only(client: &str) -> Self {
        Self {
            client: client.to_owned(),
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
        let Some(context) = context else {
            return Ok(serde_json::Map::new());
        };
        let hasher = profile.key_hasher();
        let pseudonym = |domain, value| {
            hasher
                .audit_reference_hash(domain, scope, value)
                .map_err(|_| RegistryAuditError::InvalidContext)
        };
        let client_reference = pseudonym("breg-client-v1", &context.client)?;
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
        audit.profile(),
        expected,
        &event,
        None,
    )?;
    begin_attempt(audit, event.correlation, record).await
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
        profile,
        expected,
        &event,
        None,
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
    if let Some(party) = claims.acting_for() {
        let reference = acting_for_reference(&key_hasher, &expected.activation_id, party)?;
        record["actingForReference"] = Value::String(reference);
    }
    extend_pre_io_context(
        &mut record,
        claims.audit_context(),
        profile,
        expected,
        event,
        (event.kind == PreIoAuditKind::Refusal).then_some(false),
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
    if let Some(party) = claims.acting_for() {
        let reference = acting_for_reference(&key_hasher, &expected.activation_id, party)?;
        record["actingForReference"] = Value::String(reference);
    }
    extend_pre_io_context(
        &mut record,
        claims.audit_context(),
        profile,
        expected,
        event,
        None,
    )?;
    insert_refusal_reason(&mut record, event.refusal_reason);
    Ok(record)
}

fn extend_pre_io_context(
    record: &mut Value,
    context: Option<&RequestAuditContext>,
    profile: &AuditProfile,
    expected: &ExpectedRegistryIdentity,
    event: &PreIoAudit<'_>,
    allowed: Option<bool>,
) -> Result<(), RegistryAuditError> {
    record
        .as_object_mut()
        .ok_or(RegistryAuditError::InvalidContext)?
        .extend(RequestAuditContext::fields(
            context,
            profile,
            &expected.activation_id,
            event.operation_id,
            allowed,
        )?);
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
    record_http_refusal_audit_inner(audit, expected, event, None).await
}

async fn record_http_refusal_audit_inner(
    audit: &RegistryAudit,
    expected: &ExpectedRegistryIdentity,
    event: HttpRefusalAudit<'_>,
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
        let reference = acting_for_reference(&key_hasher, &expected.activation_id, party)?;
        record.insert("actingForReference".to_owned(), Value::String(reference));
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
    let acting_for_reference = terminal
        .acting_for
        .map(|party| acting_for_reference(&key_hasher, &terminal.package_revision, party))
        .transpose()?;
    let memberships =
        if terminal.outcome != TerminalAuditOutcome::Refused && !terminal.memberships.is_empty() {
            let mut rows = terminal.memberships;
            rows.sort();
            rows.dedup();
            let projected = rows
                .into_iter()
                .map(|row| {
                    let record_reference = key_hasher
                        .audit_reference_hash(
                            "breg-record-v1",
                            &terminal.package_revision,
                            &row.record_id.to_string(),
                        )
                        .map_err(|_| RegistryAuditError::InvalidContext)?;
                    Ok(json!({
                        "recordType": row.record_type,
                        "recordReference": record_reference,
                        "recordRevision": row.record_revision,
                    }))
                })
                .collect::<Result<Vec<_>, RegistryAuditError>>()?;
            Some(Value::Array(projected))
        } else {
            None
        };
    let context = RequestAuditContext::fields(
        terminal.context.as_ref(),
        profile,
        &terminal.package_revision,
        &terminal.operation_id,
        Some(terminal.outcome != TerminalAuditOutcome::Refused),
    )?;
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
    if let Some(acting_for_reference) = acting_for_reference {
        record.insert(
            "actingForReference".to_owned(),
            Value::String(acting_for_reference),
        );
    }
    if let Some(memberships) = memberships {
        record.insert("memberships".to_owned(), memberships);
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
            correlation: RequestCorrelation::breg_created(),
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
