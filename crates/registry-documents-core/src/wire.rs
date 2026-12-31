// SPDX-License-Identifier: Apache-2.0

//! HTTP wire documents the runtime writes and every client reads.

use std::fmt;

pub use registry_platform_audit::operator_reason::{
    reason_code, OperatorReason, OperatorReference, ReasonCode, MAXIMUM_OPERATOR_REFERENCE_CHARS,
};
use registry_platform_yaml::{Digest, ExternalId, Invalid, LocalId};
use serde::{Deserialize, Deserializer, Serialize};

use crate::access::DocumentAction;
use crate::custody::{ContentType, DocumentStatus, PolicyBinding};
use crate::problem::{type_uri, ProblemCode};
use crate::project::ActorKind;

/// The most bytes a document label may hold.
pub const MAXIMUM_LABEL_BYTES: usize = 256;

/// The page size a list answers with when the caller names none.
pub const DEFAULT_PAGE_SIZE: u32 = 50;

/// The most items one list page may carry, whatever the caller asks.
pub const MAXIMUM_PAGE_SIZE: u32 = 100;

#[cfg(feature = "schema")]
const PARTY_UUID_PATTERN: &str = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";

/// The body of `POST /v1/documents`: reserve one document and the upload of
/// its single version. Size and media type are refused here, before any
/// byte moves.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReserveDocumentRequest {
    /// The document policy the document is held under.
    pub policy_id: String,
    /// Who holds the document in custody. A person may omit it and holds the
    /// document itself; a service must name the subject it places the
    /// document for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custodian: Option<CustodianRef>,
    /// The digest the content must have, `sha256:` and 64 lowercase hex.
    pub expected_digest: Digest,
    /// The exact content length in bytes.
    pub length: u64,
    /// The media type the content is declared as; the content PUT must send
    /// exactly this `Content-Type`.
    pub media_type: String,
    /// The issuing institution, when the caller repeats it. The institution
    /// recorded is always the caller's access profile's; a different value
    /// is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuing_institution: Option<ExternalId>,
    /// A display label the caller chooses. It is stored and returned as
    /// written and never used for an authorization decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<DocumentLabel>,
    /// The party's lowercase, hyphenated UUID in the policy's register.
    /// Only a service reserving under a policy with `representation` may supply it.
    #[serde(
        default,
        deserialize_with = "present_party",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(extend("format" = "uuid", "pattern" = PARTY_UUID_PATTERN))
    )]
    pub party: Option<String>,
}

fn present_party<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// A caller-chosen display label: one to 256 bytes of text without control
/// characters. It is untrusted: the runtime stores and returns it, and
/// decides nothing by it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct DocumentLabel(String);

impl DocumentLabel {
    pub fn new(text: impl Into<String>) -> Result<Self, Invalid> {
        let text = text.into();
        if text.is_empty() || text.len() > MAXIMUM_LABEL_BYTES || text.chars().any(char::is_control)
        {
            return Err(Invalid::expected(
                "one to 256 bytes of text without control characters",
                "Shorten the label and remove line breaks, tabs, and other control characters.",
            ));
        }
        Ok(Self(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DocumentLabel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for DocumentLabel {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::new(text).map_err(Invalid::into_error)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for DocumentLabel {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "DocumentLabel".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 1,
            "maxLength": MAXIMUM_LABEL_BYTES,
            "pattern": "^[^\\p{Cc}]+$",
            "description": "One to 256 bytes of text without control characters. Untrusted: stored and returned, never used for authorization.",
        })
    }
}

/// The custodian a reservation names: a subject at the caller's issuer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustodianRef {
    /// The issuer the person signs in with, also when it is the issuer of
    /// their access tokens. A service that places a document in a person's
    /// custody must name it when the deployment verifies call contexts. An
    /// answer gives it only when it is another issuer than the tokens'.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_issuer: Option<ExternalId>,
    pub subject: ExternalId,
}

/// Read a custodian in an answer. A request refuses a member it does not
/// know; an answer of a later release may hold one.
fn answered_custodian<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<CustodianRef, D::Error> {
    #[derive(Deserialize)]
    struct Answered {
        #[serde(rename = "signInIssuer")]
        sign_in_issuer: Option<ExternalId>,
        subject: ExternalId,
    }
    let Answered {
        sign_in_issuer,
        subject,
    } = Answered::deserialize(deserializer)?;
    Ok(CustodianRef {
        sign_in_issuer,
        subject,
    })
}

/// Read a grantee in an answer, as [`answered_custodian`] does.
fn answered_grantee<'de, D: Deserializer<'de>>(deserializer: D) -> Result<GranteeRef, D::Error> {
    #[derive(Deserialize)]
    struct Answered {
        issuer: Option<ExternalId>,
        #[serde(rename = "signInIssuer")]
        sign_in_issuer: Option<ExternalId>,
        subject: ExternalId,
        kind: ActorKind,
    }
    let Answered {
        issuer,
        sign_in_issuer,
        subject,
        kind,
    } = Answered::deserialize(deserializer)?;
    Ok(GranteeRef {
        issuer,
        sign_in_issuer,
        subject,
        kind,
    })
}

/// The answer to a reservation: the document, its version, and where to
/// send the content.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct ReservationView {
    pub document: DocumentView,
    /// The route the content is sent to with `PUT`.
    pub upload_path: String,
    /// When the reservation lapses if no matching content arrived, RFC 3339.
    pub upload_expires_at: String,
}

/// One document as the caller reads it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct DocumentView {
    pub id: String,
    pub policy: PolicyBinding,
    #[serde(deserialize_with = "answered_custodian")]
    pub custodian: CustodianRef,
    pub version: DocumentVersionView,
    /// The label the reserving caller chose, as written. Untrusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The party's lowercase, hyphenated UUID supplied at reservation.
    /// Only the reserving service and an authorised representative see it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend("format" = "uuid", "pattern" = PARTY_UUID_PATTERN))
    )]
    pub party: Option<String>,
    /// What the reading caller may do to this document now, in vocabulary
    /// order.
    pub actions: Vec<DocumentAction>,
}

/// One document version: its declared and verified content, and the one
/// status a client acts on.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct DocumentVersionView {
    pub id: String,
    pub status: DocumentStatus,
    pub media_type: String,
    pub expected_digest: Digest,
    pub length: u64,
    pub reserved_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalized_at: Option<String>,
}

/// One page of documents, oldest first. A caller sees documents they hold
/// in custody or reserved. A representative sees only documents covered by
/// their mandate for the selected party.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct DocumentPage {
    pub items: Vec<DocumentView>,
    /// The cursor of the next page; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// The body of `POST /v1/documents/{documentId}/grants`: name one recipient
/// for one exact version.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssueGrantRequest {
    /// The exact document version the grant releases.
    pub version_id: String,
    /// The one named person the grant releases it to.
    pub grantee: GranteeRef,
    /// Hours until the grant expires; the policy default when absent, and at
    /// most the policy maximum. The expiry is fixed at issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_hours: Option<u32>,
}

/// The recipient a grant names: a subject at one issuer, and the actor kind
/// a caller must resolve to for the grant to release anything to it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GranteeRef {
    /// The issuer of the recipient's own access tokens, one of those the
    /// deployment accepts. A request that leaves it out names the caller's
    /// issuer; an answer always gives it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<ExternalId>,
    /// The issuer the person signs in with, also when it is the issuer of
    /// their access tokens. A grant to a person must name it when the
    /// deployment verifies call contexts. With another issuer than the
    /// tokens', the grant opens only for a call whose verified call context
    /// names it and `subject`, and an answer gives it only then. Not for a
    /// service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_issuer: Option<ExternalId>,
    pub subject: ExternalId,
    pub kind: ActorKind,
}

impl GranteeRef {
    /// Whether this grantee, as an answer gives it, is the one a request
    /// asked for. An answer omits the sign-in provider when it issued
    /// the recipient's access token. An older answer without an issuer
    /// can match only a request for the caller's own issuer.
    #[must_use]
    pub fn answers(&self, asked: &GranteeRef, token_issuer: Option<&str>) -> bool {
        let recipient_issuer = self
            .issuer
            .as_ref()
            .map(ExternalId::as_str)
            .or(token_issuer);
        self.subject == asked.subject
            && (asked.issuer.is_none() || self.issuer == asked.issuer)
            && self.kind == asked.kind
            && (self.sign_in_issuer == asked.sign_in_issuer
                || self.sign_in_issuer.is_none()
                    && asked.sign_in_issuer.as_ref().map(ExternalId::as_str) == recipient_issuer)
    }
}

/// Where a grant stands.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum GrantState {
    Active,
    Expired,
    Revoked,
}

/// One document grant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct DocumentGrantView {
    pub id: String,
    pub document_id: String,
    pub version_id: String,
    #[serde(deserialize_with = "answered_grantee")]
    pub grantee: GranteeRef,
    pub state: GrantState,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// One page of document grants, oldest first.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct DocumentGrantPage {
    pub items: Vec<DocumentGrantView>,
    /// The cursor of the next page; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// One policy the caller may place documents under, with the restrictions a
/// client checks before it uploads.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct DocumentPolicyView {
    pub id: LocalId,
    pub version: String,
    pub label: String,
    pub maximum_document_bytes: u64,
    pub allowed_content_types: Vec<ContentType>,
    pub grant_expiry_hours: u32,
    pub maximum_grant_expiry_hours: u32,
}

/// The policies the caller may place documents under, by id.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct DocumentPolicyList {
    pub items: Vec<DocumentPolicyView>,
}

/// Where one piece of dispatched work stands: a verification job, an
/// erasure job, or a hook delivery, as its dispatch table stores it. A hook
/// delivery is never `unknown` or `cancelled`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum WorkState {
    Pending,
    Leased,
    Delivered,
    DeadLettered,
    Expired,
    Unknown,
    Cancelled,
}

impl WorkState {
    /// Every state, in declaration order.
    pub const ALL: [Self; 7] = [
        Self::Pending,
        Self::Leased,
        Self::Delivered,
        Self::DeadLettered,
        Self::Expired,
        Self::Unknown,
        Self::Cancelled,
    ];

    /// The spelling the wire and the dispatch tables use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Leased => "leased",
            Self::Delivered => "delivered",
            Self::DeadLettered => "dead-lettered",
            Self::Expired => "expired",
            Self::Unknown => "unknown",
            Self::Cancelled => "cancelled",
        }
    }

    /// The state `text` spells exactly, if any.
    #[must_use]
    pub fn from_str_exact(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_str() == text)
    }
}

/// Why a dead-lettered job stopped. The job tables keep no failure code, so
/// the class is read from the attempt count: a job that used every attempt
/// its policy allows exhausted them, and one that stopped earlier was ended
/// by a permanent failure.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum JobFailureClass {
    AttemptsExhausted,
    FailedPermanently,
}

/// One content verification job, the one under its version's current
/// verifier binding, as an operator reads it: identifiers, state, and
/// times. Never content, a label, a custodian, a grant, or a digest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct VerificationJobView {
    pub version_id: String,
    pub document_id: String,
    pub policy_id: LocalId,
    pub state: WorkState,
    /// Advanced by every replay; an action names the generation it acts on.
    pub generation: u64,
    /// Attempts used in this generation.
    pub attempt: u32,
    /// Present while the job is dead-lettered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_class: Option<JobFailureClass>,
    /// When the job last changed state, RFC 3339.
    pub updated_at: String,
    /// When the next attempt is due, while the job is pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead_lettered_at: Option<String>,
}

/// One page of verification jobs, in version reservation order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct VerificationJobPage {
    pub items: Vec<VerificationJobView>,
    /// The cursor of the next page; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// One erasure job as an operator reads it: the verification job's fields
/// and when the version's erasure fell due.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct ErasureJobView {
    pub version_id: String,
    pub document_id: String,
    pub policy_id: LocalId,
    pub state: WorkState,
    /// Advanced by every replay; an action names the generation it acts on.
    pub generation: u64,
    /// Attempts used in this generation.
    pub attempt: u32,
    /// Present while the job is dead-lettered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_class: Option<JobFailureClass>,
    /// When the job last changed state, RFC 3339.
    pub updated_at: String,
    /// When the next attempt is due, while the job is pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead_lettered_at: Option<String>,
    /// When the version's cleanup grace ended and its erasure fell due.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<String>,
}

/// One page of erasure jobs, in version reservation order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct ErasureJobPage {
    pub items: Vec<ErasureJobView>,
    /// The cursor of the next page; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// One hook delivery as an operator reads it: which hook, trigger, and
/// destination, under which policy, and where it stands. Never the payload,
/// a URL, a document, version, or grant id, or anything the event projects.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct HookDeliveryView {
    pub event_id: String,
    /// The delivery's key beside the event id.
    pub delivery_id: String,
    /// The hook in `documents.yaml` the event was captured for.
    pub hook_id: String,
    pub trigger: String,
    /// The destination id the runtime configuration binds under
    /// `destinations.hooks`; never its URL.
    pub destination_id: String,
    pub policy_id: LocalId,
    pub state: WorkState,
    /// Advanced by every replay; an action names the generation it acts on.
    pub generation: u64,
    /// Attempts used in this generation.
    pub attempt: u32,
    /// The closed reason the delivery was dead-lettered for, while it is
    /// dead-lettered and a reason was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_class: Option<String>,
    /// When the event was captured, RFC 3339.
    pub created_at: String,
    /// When the delivery last changed state, RFC 3339.
    pub updated_at: String,
    /// When the next attempt is due, while the delivery is pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead_lettered_at: Option<String>,
}

/// One page of hook deliveries, in capture order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct HookDeliveryPage {
    pub items: Vec<HookDeliveryView>,
    /// The cursor of the next page; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Why an operator replays or discards an item, from a closed list. The
/// journal records the code in clear. The operator chooses it and writes no
/// text of its own. A meaning other products share uses the platform
/// spelling from [`reason_code`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum OperatorReasonCode {
    /// The verifier or the storage answers again after an outage. Usually a
    /// replay.
    DependencyRestored,
    /// The hook receiver answers again after an outage. Usually a replay.
    ReceiverRecovered,
    /// A setting that made the work fail, such as a verifier binding, a
    /// storage credential, or a receiver's acknowledgement, was corrected.
    /// Usually a replay.
    ConfigurationCorrected,
    /// The hook destination the delivery names is retired and its receiver
    /// no longer answers. Usually a discard.
    DestinationRetired,
    /// The content will never be verified, and the owning system uploads
    /// the document again. Usually a discard.
    ReuploadRequired,
    /// The action is taken under an incident. It requires an operator
    /// reference.
    Incident,
    /// None of the others. It requires an operator reference.
    Other,
}

impl OperatorReasonCode {
    /// Every reason code, in declaration order.
    pub const ALL: [Self; 7] = [
        Self::DependencyRestored,
        Self::ReceiverRecovered,
        Self::ConfigurationCorrected,
        Self::DestinationRetired,
        Self::ReuploadRequired,
        Self::Incident,
        Self::Other,
    ];

    /// The spelling the wire and the journal use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DependencyRestored => "dependency-restored",
            Self::ReceiverRecovered => reason_code::RECEIVER_RECOVERED,
            Self::ConfigurationCorrected => "configuration-corrected",
            Self::DestinationRetired => "destination-retired",
            Self::ReuploadRequired => "reupload-required",
            Self::Incident => reason_code::INCIDENT,
            Self::Other => reason_code::OTHER,
        }
    }

    /// The reason code `text` spells exactly, if any.
    #[must_use]
    pub fn from_str_exact(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.as_str() == text)
    }

    /// Whether an action under this code must name an operator reference.
    #[must_use]
    pub const fn requires_reference(self) -> bool {
        matches!(self, Self::Incident | Self::Other)
    }
}

impl ReasonCode for OperatorReasonCode {
    fn as_str(&self) -> &'static str {
        OperatorReasonCode::as_str(*self)
    }

    fn requires_reference(&self) -> bool {
        OperatorReasonCode::requires_reference(*self)
    }
}

impl fmt::Display for OperatorReasonCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The body of an operator replay or discard: the generation the operator
/// read the item at, the reason code it acts under, and, optionally, the
/// operator reference. The action is refused unless the item is still at
/// that generation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperatorActionRequest {
    /// The item's generation, as the operator read it.
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub expected_generation: u64,
    /// Why the operator acts. The journal records it in clear.
    pub reason_code: OperatorReasonCode,
    /// The identifier of the operator's change or incident record in an
    /// external tracker. Required with the `incident` and `other` reason
    /// codes. The journal records it in clear, so it names a ticket or a
    /// change, never a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_reference: Option<OperatorReference>,
}

impl OperatorActionRequest {
    /// The reason the request carries.
    #[must_use]
    pub fn reason(&self) -> OperatorReason<OperatorReasonCode> {
        OperatorReason {
            reason_code: self.reason_code,
            operator_reference: self.operator_reference.clone(),
        }
    }

    /// Refuse a generation below one, and a reason code that requires an
    /// operator reference without one.
    ///
    /// # Errors
    ///
    /// [`ProblemCode::RequestUnprocessable`] for any value outside those
    /// bounds.
    pub fn check(&self) -> Result<(), ProblemCode> {
        if self.expected_generation == 0 || self.reason().check().is_err() {
            return Err(ProblemCode::RequestUnprocessable);
        }
        Ok(())
    }
}

/// The problem document every refusal answers with, as a client reads it.
/// Field names match the Registry Stack problem envelope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProblemDocument {
    #[serde(rename = "type")]
    pub type_uri: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    pub code: String,
    pub trace_id: String,
    /// The item's generation, on `operator.generation-mismatch` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_generation: Option<u64>,
}

impl ProblemDocument {
    /// The closed-vocabulary code this document carries, when the document
    /// is exactly the one the runtime renders for that code: the type URI,
    /// title, detail, and status all match what the vocabulary pins.
    #[must_use]
    pub fn problem(&self) -> Option<ProblemCode> {
        let code = ProblemCode::from_code(&self.code)?;
        (self.type_uri == type_uri(code.code())
            && self.status == code.http_status()
            && self.title == code.title()
            && self.detail == code.detail())
        .then_some(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rendered(code: ProblemCode) -> serde_json::Value {
        json!({
            "type": type_uri(code.code()),
            "title": code.title(),
            "status": code.http_status(),
            "detail": code.detail(),
            "code": code.code(),
            "traceId": "0af7651916cd43dd8448eb211c80319c",
        })
    }

    #[test]
    fn a_rendered_problem_reads_back_as_its_code() {
        for code in ProblemCode::ALL {
            let document: ProblemDocument = serde_json::from_value(rendered(*code)).unwrap();
            assert_eq!(document.problem(), Some(*code));
        }
    }

    #[test]
    fn an_answer_that_names_no_sign_in_issuer_stands_for_the_token_s_own() {
        const HOME: &str = "https://people.example";
        const BANK: &str = "https://bank.example";
        let person = |issuer: Option<&str>| GranteeRef {
            issuer: None,
            sign_in_issuer: issuer.map(|issuer| ExternalId::new(issuer).unwrap()),
            subject: ExternalId::new("mara").unwrap(),
            kind: ActorKind::Human,
        };
        for (answer, asked, same) in [
            (None, None, true),
            (None, Some(HOME), true),
            (Some(HOME), Some(HOME), true),
            (Some(BANK), Some(BANK), true),
            (None, Some(BANK), false),
            (Some(BANK), None, false),
            (Some(HOME), None, false),
            (Some(BANK), Some(HOME), false),
        ] {
            assert_eq!(
                person(answer).answers(&person(asked), Some(HOME)),
                same,
                "{answer:?} for {asked:?}"
            );
        }
        // Without the token's issuer, a missing one says nothing.
        assert!(!person(None).answers(&person(Some(HOME)), None));
        assert!(person(None).answers(&person(None), None));

        let at_bank = |provider| GranteeRef {
            issuer: Some(ExternalId::new(BANK).unwrap()),
            ..person(provider)
        };
        assert!(at_bank(None).answers(&at_bank(Some(BANK)), Some(HOME)));
        assert!(!at_bank(None).answers(&at_bank(Some(HOME)), Some(HOME)));
        assert!(!person(Some(BANK)).answers(&at_bank(Some(BANK)), Some(HOME)));
        let mut elsewhere = at_bank(Some(BANK));
        elsewhere.issuer = Some(ExternalId::new(HOME).unwrap());
        assert!(!elsewhere.answers(&at_bank(Some(BANK)), Some(HOME)));
        let mut other = person(None);
        other.subject = ExternalId::new("dina").unwrap();
        assert!(!other.answers(&person(None), Some(HOME)));
        other = person(None);
        other.kind = ActorKind::Service;
        assert!(!other.answers(&person(None), Some(HOME)));
    }

    #[test]
    fn a_reservation_request_refuses_unknown_members_and_malformed_digests() {
        let valid = json!({
            "policyId": "citizen-delivery",
            "custodian": {"subject": "citizen-1"},
            "expectedDigest": format!("sha256:{}", "a".repeat(64)),
            "length": 10,
            "mediaType": "application/pdf",
        });
        let request: ReserveDocumentRequest = serde_json::from_value(valid.clone()).unwrap();
        assert_eq!(request.length, 10);
        let mut extra = valid.clone();
        extra["custodianInstitution"] = json!("someone-else");
        assert!(serde_json::from_value::<ReserveDocumentRequest>(extra).is_err());
        let mut upper = valid;
        upper["expectedDigest"] = json!(format!("sha256:{}", "A".repeat(64)));
        assert!(serde_json::from_value::<ReserveDocumentRequest>(upper).is_err());
    }

    #[test]
    fn reservation_replay_preserves_a_party_only_when_supplied() {
        let mut body = json!({
            "policyId": "named-share",
            "custodian": {"subject": "citizen-1"},
            "expectedDigest": format!("sha256:{}", "a".repeat(64)),
            "length": 10,
            "mediaType": "application/pdf",
        });
        let plain: ReserveDocumentRequest = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(serde_json::to_value(plain).unwrap(), body);
        body["party"] = json!("3f6c1a52-8b7e-4d0a-9c15-2e4b7a9d6f10");
        let assigned: ReserveDocumentRequest = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(serde_json::to_value(assigned).unwrap(), body);
        for party in [json!(null), json!(false), json!(42), json!([]), json!({})] {
            body["party"] = party;
            let error = serde_json::from_value::<ReserveDocumentRequest>(body.clone()).unwrap_err();
            assert_eq!(error.classify(), serde_json::error::Category::Data);
        }
    }

    #[test]
    fn a_reservation_request_may_omit_the_custodian_and_replays_without_it() {
        let body = json!({
            "policyId": "citizen-delivery",
            "expectedDigest": format!("sha256:{}", "a".repeat(64)),
            "length": 10,
            "mediaType": "application/pdf",
        });
        let request: ReserveDocumentRequest = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(request.custodian, None);
        assert_eq!(serde_json::to_value(&request).unwrap(), body);
        let mut null = body;
        null["custodian"] = serde_json::Value::Null;
        let nulled: ReserveDocumentRequest = serde_json::from_value(null).unwrap();
        assert_eq!(nulled.custodian, None);
    }

    #[test]
    fn a_label_is_bounded_text_without_control_characters() {
        assert_eq!(
            DocumentLabel::new("Birth certificate, 2024")
                .unwrap()
                .as_str(),
            "Birth certificate, 2024"
        );
        assert!(DocumentLabel::new("é".repeat(MAXIMUM_LABEL_BYTES / 2)).is_ok());
        for refused in [
            String::new(),
            "a".repeat(MAXIMUM_LABEL_BYTES + 1),
            "line\nbreak".to_owned(),
            "tab\there".to_owned(),
            "escape\u{1b}[31m".to_owned(),
            "next\u{85}line".to_owned(),
        ] {
            assert!(DocumentLabel::new(refused.clone()).is_err(), "{refused:?}");
            let body = json!({
                "policyId": "citizen-delivery",
                "custodian": {"subject": "citizen-1"},
                "expectedDigest": format!("sha256:{}", "a".repeat(64)),
                "length": 10,
                "mediaType": "application/pdf",
                "label": refused,
            });
            assert!(serde_json::from_value::<ReserveDocumentRequest>(body).is_err());
        }
    }

    #[test]
    fn a_grant_request_names_one_version_and_one_subject_of_one_kind() {
        let request: IssueGrantRequest = serde_json::from_value(json!({
            "versionId": "v",
            "grantee": {"subject": "reader-1", "kind": "human"},
        }))
        .unwrap();
        assert_eq!(request.expiry_hours, None);
        assert_eq!(request.grantee.kind, ActorKind::Human);
        assert_eq!(request.grantee.issuer, None);
        let elsewhere: IssueGrantRequest = serde_json::from_value(json!({
            "versionId": "v",
            "grantee": {"subject": "reader-1", "kind": "human", "issuer": "https://people.example.test"},
        }))
        .unwrap();
        assert_eq!(
            elsewhere.grantee.issuer.as_ref().map(ExternalId::as_str),
            Some("https://people.example.test")
        );
        for refused in [
            json!({"versionId": "v", "grantee": {"subject": "r"}}),
            json!({"versionId": "v", "grantee": {"subject": "r", "kind": "organization"}}),
            json!({"versionId": "v", "grantee": {"subject": "r", "kind": "human", "issuer": ""}}),
            json!({"versionId": "v", "grantee": {"subject": "r", "kind": "human", "realm": "x"}}),
            json!({"versionId": "v", "grantee": {"organization": "x"}}),
            json!({"versionId": "v", "grantee": {"subject": "r", "kind": "human"}, "renewable": true}),
        ] {
            assert!(serde_json::from_value::<IssueGrantRequest>(refused).is_err());
        }
    }

    #[test]
    fn a_grant_request_may_name_the_issuer_its_recipient_signs_in_with() {
        let body = json!({
            "versionId": "v",
            "grantee": {
                "subject": "reader-1",
                "kind": "human",
                "signInIssuer": "https://provider.example.test",
            },
        });
        let request: IssueGrantRequest = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(
            request
                .grantee
                .sign_in_issuer
                .as_ref()
                .map(ExternalId::as_str),
            Some("https://provider.example.test")
        );
        assert_eq!(serde_json::to_value(&request).unwrap(), body);
        let mut empty = body;
        empty["grantee"]["signInIssuer"] = json!("");
        assert!(serde_json::from_value::<IssueGrantRequest>(empty).is_err());
    }

    #[test]
    fn an_operator_action_names_a_generation_a_reason_code_and_an_optional_reference() {
        let request: OperatorActionRequest = serde_json::from_value(json!({
            "expectedGeneration": 2,
            "reasonCode": "dependency-restored",
        }))
        .unwrap();
        assert_eq!(request.expected_generation, 2);
        assert_eq!(request.reason_code, OperatorReasonCode::DependencyRestored);
        assert_eq!(request.operator_reference, None);
        assert_eq!(request.check(), Ok(()));
        for code in ["other", "incident"] {
            let referenced: OperatorActionRequest = serde_json::from_value(json!({
                "expectedGeneration": 1,
                "reasonCode": code,
                "operatorReference": "OPS-1042",
            }))
            .unwrap();
            assert_eq!(
                referenced
                    .operator_reference
                    .as_ref()
                    .map(OperatorReference::as_str),
                Some("OPS-1042")
            );
            assert_eq!(referenced.check(), Ok(()));
            assert_eq!(
                serde_json::to_value(&referenced).unwrap(),
                json!({"expectedGeneration": 1, "reasonCode": code, "operatorReference": "OPS-1042"})
            );
            assert_eq!(
                referenced.reason(),
                OperatorReason {
                    reason_code: referenced.reason_code,
                    operator_reference: referenced.operator_reference.clone(),
                }
            );
        }
        assert!(serde_json::to_value(&request)
            .unwrap()
            .get("operatorReference")
            .is_none());
        for refused in [
            json!({"expectedGeneration": 1}),
            json!({"reasonCode": "other", "operatorReference": "OPS-1"}),
            json!({"expectedGeneration": -1, "reasonCode": "dependency-restored"}),
            json!({"expectedGeneration": "1", "reasonCode": "dependency-restored"}),
            json!({"expectedGeneration": 1, "reasonCode": "dependency-restored", "force": true}),
            json!({"expectedGeneration": 1, "reason": "the verifier answers again"}),
            json!({"expectedGeneration": 1, "reasonCode": "dependency-restored", "reason": "r"}),
            json!({"expectedGeneration": 1, "reasonCode": "because"}),
            json!({"expectedGeneration": 1, "reasonCode": "Dependency-Restored"}),
            json!({"expectedGeneration": 1, "reasonCode": "dependency_restored"}),
            json!({"expectedGeneration": 1, "reasonCode": ""}),
            json!({"expectedGeneration": 1, "reasonCode": "other", "operatorReference": "a ticket"}),
            json!({"expectedGeneration": 1, "reasonCode": "other", "operatorReference": ""}),
            json!({"expectedGeneration": 1, "reasonCode": "other", "operatorReference": 7}),
        ] {
            assert!(
                serde_json::from_value::<OperatorActionRequest>(refused.clone()).is_err(),
                "{refused}"
            );
        }
        for (expected_generation, reason_code, operator_reference) in [
            (0, OperatorReasonCode::DependencyRestored, None),
            (1, OperatorReasonCode::Other, None),
            (1, OperatorReasonCode::Incident, None),
        ] {
            let request = OperatorActionRequest {
                expected_generation,
                reason_code,
                operator_reference,
            };
            assert_eq!(
                request.check(),
                Err(ProblemCode::RequestUnprocessable),
                "{request:?}"
            );
        }
    }

    #[test]
    fn every_reason_code_is_spelled_lower_case_hyphenated_and_parses_back() {
        let spellings: Vec<&str> = OperatorReasonCode::ALL
            .iter()
            .map(|code| code.as_str())
            .collect();
        assert_eq!(
            spellings,
            [
                "dependency-restored",
                "receiver-recovered",
                "configuration-corrected",
                "destination-retired",
                "reupload-required",
                "incident",
                "other",
            ]
        );
        for code in OperatorReasonCode::ALL {
            assert_eq!(
                OperatorReasonCode::from_str_exact(code.as_str()),
                Some(code)
            );
            assert_eq!(serde_json::to_value(code).unwrap(), json!(code.as_str()));
            assert_eq!(code.to_string(), code.as_str());
            assert_eq!(ReasonCode::as_str(&code), code.as_str());
            assert!(code
                .as_str()
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-'));
        }
        for unknown in ["", "Other", "other ", "dependency_restored", "reason"] {
            assert_eq!(
                OperatorReasonCode::from_str_exact(unknown),
                None,
                "{unknown:?}"
            );
        }
        assert!(OperatorReasonCode::ALL
            .iter()
            .filter(|code| code.requires_reference())
            .eq([&OperatorReasonCode::Incident, &OperatorReasonCode::Other]));
    }

    #[test]
    fn the_shared_meanings_use_the_platform_spellings() {
        use registry_platform_audit::operator_reason::reason_code;
        assert_eq!(
            OperatorReasonCode::ReceiverRecovered.as_str(),
            reason_code::RECEIVER_RECOVERED
        );
        assert_eq!(OperatorReasonCode::Incident.as_str(), reason_code::INCIDENT);
        assert_eq!(OperatorReasonCode::Other.as_str(), reason_code::OTHER);
    }

    #[test]
    fn a_generation_mismatch_names_the_current_generation() {
        let mut value = rendered(ProblemCode::OperatorGenerationMismatch);
        value["currentGeneration"] = json!(3);
        let document: ProblemDocument = serde_json::from_value(value).unwrap();
        assert_eq!(document.current_generation, Some(3));
        assert_eq!(
            document.problem(),
            Some(ProblemCode::OperatorGenerationMismatch)
        );
        let plain: ProblemDocument =
            serde_json::from_value(rendered(ProblemCode::RequestInvalid)).unwrap();
        assert_eq!(plain.current_generation, None);
        assert!(serde_json::to_value(&plain)
            .unwrap()
            .get("currentGeneration")
            .is_none());
    }

    #[test]
    fn work_states_are_spelled_as_the_dispatch_tables_store_them() {
        for state in WorkState::ALL {
            assert_eq!(serde_json::to_value(state).unwrap(), state.as_str());
            assert_eq!(WorkState::from_str_exact(state.as_str()), Some(state));
        }
        assert_eq!(WorkState::DeadLettered.as_str(), "dead-lettered");
        assert_eq!(WorkState::from_str_exact("dead_lettered"), None);
        assert_eq!(WorkState::from_str_exact("Pending"), None);
        assert_eq!(
            serde_json::to_value(JobFailureClass::AttemptsExhausted).unwrap(),
            "attempts-exhausted"
        );
    }

    /// An operator view has no place for a value about a person or a
    /// destination: one in an answer is not carried on.
    #[test]
    fn operator_views_carry_no_other_member() {
        fn kept<T: serde::de::DeserializeOwned + Serialize>(
            value: &serde_json::Value,
        ) -> serde_json::Value {
            serde_json::to_value(serde_json::from_value::<T>(value.clone()).unwrap()).unwrap()
        }
        let job = json!({
            "versionId": "v", "documentId": "d", "policyId": "citizen-delivery",
            "state": "dead-lettered", "generation": 2, "attempt": 231,
            "failureClass": "attempts-exhausted", "updatedAt": "t", "deadLetteredAt": "t",
        });
        for extra in ["label", "custodian", "digest"] {
            let mut widened = job.clone();
            widened[extra] = json!("x");
            assert_eq!(kept::<VerificationJobView>(&widened), job);
            assert_eq!(kept::<ErasureJobView>(&widened), job);
        }
        let delivery = json!({
            "eventId": "e", "deliveryId": "document-version-ready",
            "hookId": "document-version-ready", "trigger": "document-version.ready",
            "destinationId": "owning-system-events", "policyId": "citizen-delivery",
            "state": "dead-lettered", "generation": 1, "attempt": 2,
            "failureClass": "transport-failed", "createdAt": "t", "updatedAt": "t",
        });
        for extra in ["payload", "url", "documentId"] {
            let mut widened = delivery.clone();
            widened[extra] = json!("x");
            assert_eq!(kept::<HookDeliveryView>(&widened), delivery);
        }
    }

    #[test]
    fn a_problem_that_differs_from_the_vocabulary_is_not_recognized() {
        let mut value = rendered(ProblemCode::RequestNotFound);
        value["status"] = json!(400);
        let document: ProblemDocument = serde_json::from_value(value).unwrap();
        assert_eq!(document.problem(), None);
        let mut value = rendered(ProblemCode::RequestNotFound);
        value["extra"] = json!(true);
        assert!(serde_json::from_value::<ProblemDocument>(value).is_err());
    }
}

/// An authorized lookup of an exact creation request. Absence means no
/// committed receipt at the instant of the read. An earlier submission can
/// still arrive later. The original key must be retained for that reason.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
#[serde(tag = "status", content = "value", rename_all = "kebab-case")]
pub enum Receipt<T> {
    Absent,
    Found(T),
}

/// How an idempotency key was settled. `Closed` is final: the key creates
/// nothing now or later, also for a request that is still on its way.
/// `Found` is what the key had already created, and closing undoes nothing.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
#[serde(tag = "status", content = "value", rename_all = "kebab-case")]
pub enum Settlement<T> {
    Closed,
    Found(T),
}
