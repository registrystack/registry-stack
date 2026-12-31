// SPDX-License-Identifier: Apache-2.0

//! Document operations: reserve a document, accept its content, read and
//! list documents, release content, and issue, revoke, and list document
//! grants.
//!
//! Every operation acts for one verified [`Caller`] and answers with a view
//! or a problem from the closed vocabulary. What the caller may do is
//! decided against its resolved access profile and the document's frozen
//! custody or party binding. A representative sees only the chosen party's
//! documents under policies covered by the mandate. An unknown document
//! and one the caller may not see answer the same `resource.not-found`.
//!
//! A store, storage, or audit failure is logged and answered as
//! `service.unavailable`; nothing is released or finalized past a failure.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use futures::Stream;
use registry_documents_core::{
    admit_reservation, allowed_actions, check_custodian_quota, place_custody, standing, ActorKind,
    Caller, ContentType, CustodianRef, Custody, CustodyAsk, DocumentAction, DocumentPage,
    DocumentPolicy, DocumentPolicyList, DocumentPolicyView, DocumentStatus, DocumentVersionView,
    DocumentView, DocumentsProject, Eligibility, ErasureState, PolicyBinding, Principal,
    ProblemCode, Receipt, ReservationAsk, ReservationView, ReserveDocumentRequest, Settlement,
    Standing, UploadState, VerificationState, MAXIMUM_PAGE_SIZE, UPLOAD_CONTENT_PATH,
};
use registry_platform_audit::CallContextAudit;
use registry_platform_authcommon::FailedCheck;
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_dispatch::postgres::{enqueue, JobKey, JobTable};
use registry_platform_objectstore::ObjectStoreError;
use registry_platform_oidc::call_context::VerifiedCallContext;
use registry_platform_oidc::mandate::{Mandate, MandateOperation};
use registry_platform_yaml::{Digest, ExternalId, LocalId};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tokio::sync::Notify;
use tokio_postgres::{types::ToSql, Row};
use uuid::Uuid;

use crate::audit::{
    DocumentsAudit, CONTENT_DOWNLOAD_EVENT, DOCUMENT_LIST_EVENT, DOCUMENT_READ_EVENT,
    UPLOAD_CONTENT_EVENT, UPLOAD_RESERVATION_EVENT,
};
use crate::content::{
    digest_hex, pin_storage, read_hashing, BodyRefusal, ContentStorage, StorageError,
};
use crate::hooks::ActivatedHooks;
use crate::store::PostgresStore;
use crate::transfer::{ReleaseBody, TransferBudget, TransferDeadline};
use crate::verification::job_part;

mod erasure;
mod grants;
mod operator;
mod recovery;

pub use operator::OperatorScope;
pub use recovery::{OperatorAction, WorkItem, WorkView};

/// The idempotency operation a reservation is keyed under.
const RESERVE_OPERATION: &str = "document.reserve";

/// The route an upload's content is sent to.
#[must_use]
pub fn upload_path(upload_id: Uuid) -> String {
    UPLOAD_CONTENT_PATH.replace("{uploadId}", &upload_id.to_string())
}

/// Content released to a reader: the exact bytes of one version, checked
/// against its digest and length before the first byte, streamed under the
/// transfer budget until the deadline.
pub struct ReleasedContent {
    pub media_type: String,
    pub length: u64,
    pub body: ReleaseBody,
}

impl std::fmt::Debug for ReleasedContent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReleasedContent")
            .field("media_type", &self.media_type)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

/// The answer to a content upload. `Accepted` finalized the version now;
/// `Repeated` found it finalized with the same content already.
#[derive(Debug)]
pub enum UploadOutcome {
    Accepted(DocumentView),
    Repeated(DocumentView),
}

impl UploadOutcome {
    #[must_use]
    pub fn into_view(self) -> DocumentView {
        match self {
            Self::Accepted(view) | Self::Repeated(view) => view,
        }
    }
}

/// One page request: where the previous page ended, and at most how many
/// items to return.
#[derive(Clone, Debug, Default)]
pub struct PageRequest {
    pub cursor: Option<Cursor>,
    pub limit: u32,
}

impl PageRequest {
    /// Read a page request from its query values. A malformed cursor or a
    /// limit outside one to [`MAXIMUM_PAGE_SIZE`] is `request.invalid`.
    pub fn parse(cursor: Option<&str>, limit: Option<&str>) -> Result<Self, ProblemCode> {
        let limit = match limit {
            None => registry_documents_core::DEFAULT_PAGE_SIZE,
            Some(text) => text
                .parse::<u32>()
                .ok()
                .filter(|limit| (1..=MAXIMUM_PAGE_SIZE).contains(limit))
                .ok_or(ProblemCode::RequestInvalid)?,
        };
        let cursor = cursor
            .map(|text| Cursor::decode(text).ok_or(ProblemCode::RequestInvalid))
            .transpose()?;
        Ok(Self { cursor, limit })
    }

    fn fetch(&self) -> i64 {
        i64::from(self.limit) + 1
    }
}

/// The longest cursor a caller may hand back.
pub const MAXIMUM_CURSOR_BYTES: usize = 256;

/// A position in a list: the ordering instant and the identifier that
/// breaks its ties. Encoded opaquely; a caller only hands it back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cursor {
    at: DateTime<Utc>,
    id: Uuid,
}

impl Cursor {
    fn encode(self) -> String {
        hex::encode(format!("{}:{}", self.at.timestamp_micros(), self.id))
    }

    fn decode(text: &str) -> Option<Self> {
        if text.len() > MAXIMUM_CURSOR_BYTES {
            return None;
        }
        let bytes = hex::decode(text).ok()?;
        let text = std::str::from_utf8(&bytes).ok()?;
        let (micros, id) = text.split_once(':')?;
        Some(Self {
            at: DateTime::from_timestamp_micros(micros.parse().ok()?)?,
            id: Uuid::parse_str(id).ok()?,
        })
    }
}

/// The cursor of the next page when `rows` holds more than `limit` rows,
/// at the last row of this page.
fn next_cursor<T>(rows: &[T], limit: u32, position: impl Fn(&T) -> Cursor) -> Option<String> {
    let limit = usize::try_from(limit).ok()?;
    (rows.len() > limit).then(|| position(&rows[limit - 1]).encode())
}

/// The settings a service is built with.
#[derive(Clone, Debug)]
pub struct ServiceSettings {
    /// Audiences to freeze for parties named under each local register id.
    pub register_audiences: Arc<BTreeMap<LocalId, ExternalId>>,
    /// Whether `authentication.callContext` is configured, so a person may sign
    /// in at another issuer than the one of their token.
    pub verifies_call_contexts: bool,
    /// The issuers whose access tokens this deployment accepts. A grant names
    /// a recipient at one of them.
    pub recipient_issuers: BTreeSet<String>,
    /// The binding digest of the active content verifier.
    pub verifier_binding: String,
    /// The deployment ceiling, `storage.maximumDocumentBytes`.
    pub ceiling: u64,
    /// The in-flight byte budget shared with content verification.
    pub budget: TransferBudget,
    pub deadline: TransferDeadline,
    /// How long a replay of an idempotency key is answered,
    /// `retention.receiptRetentionDays`. After it the key stays spent.
    pub idempotency_days: u32,
}

/// The document operations of one deployment.
pub struct DocumentService {
    store: PostgresStore,
    project: Arc<DocumentsProject>,
    storage: Arc<ContentStorage>,
    jobs: JobTable,
    audit: DocumentsAudit,
    /// Only the request's service carries this. Workers share the journal alone.
    call_context: Option<CallContextAudit>,
    representative: Option<(Representative, Vec<Mandate>)>,
    settings: ServiceSettings,
    hooks: ActivatedHooks,
    /// Signalled when an upload finalizes a version and enqueues its
    /// verification job, so the verification worker of this process runs
    /// it without waiting for its idle poll.
    verification_wake: Arc<Notify>,
}

impl std::fmt::Debug for DocumentService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DocumentService")
            .finish_non_exhaustive()
    }
}

/// The journal's marker for a request value that does not parse.
const UNPARSED: &str = "unparsed";

/// What the journal records for an identifier a caller sent: the value
/// once it parses under its bounded grammar, and [`UNPARSED`] when it does
/// not, so no unchecked text reaches the journal.
fn checked<T: std::fmt::Display>(parsed: Option<T>) -> String {
    parsed.map_or_else(|| UNPARSED.to_owned(), |value| value.to_string())
}

/// The problem codes that refuse a caller's authority, or conceal a target
/// the caller may not see. A refusal is built with the check it failed
/// ([`ServiceError::Refused`]), never from the bare code, so the operator's
/// counter and log line can name the check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalCode {
    ActingForUnsupported,
    AuthenticationRefused,
    CallContextInvalid,
    CallContextRequired,
    CustodyNotPermitted,
    MandateRefused,
    MandateUnavailable,
    ProfileNotAuthorized,
    ResourceNotFound,
}

impl RefusalCode {
    /// The problem this refusal answers with.
    #[must_use]
    pub const fn problem(self) -> ProblemCode {
        match self {
            Self::ActingForUnsupported => ProblemCode::ActingForUnsupported,
            Self::AuthenticationRefused => ProblemCode::AuthenticationRefused,
            Self::CallContextInvalid => ProblemCode::CallContextInvalid,
            Self::CallContextRequired => ProblemCode::CallContextRequired,
            Self::CustodyNotPermitted => ProblemCode::CustodyNotPermitted,
            Self::MandateRefused => ProblemCode::MandateRefused,
            Self::MandateUnavailable => ProblemCode::MandateUnavailable,
            Self::ProfileNotAuthorized => ProblemCode::ProfileNotAuthorized,
            Self::ResourceNotFound => ProblemCode::ResourceNotFound,
        }
    }

    /// Sort a problem into a refusal or a plain answer. The match names every
    /// code, so a code added to the vocabulary does not compile until it
    /// declares which side it is on.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub const fn of(problem: ProblemCode) -> Option<Self> {
        match problem {
            ProblemCode::ActingForUnsupported => Some(Self::ActingForUnsupported),
            ProblemCode::AuthenticationRefused => Some(Self::AuthenticationRefused),
            ProblemCode::CallContextInvalid => Some(Self::CallContextInvalid),
            ProblemCode::CallContextRequired => Some(Self::CallContextRequired),
            ProblemCode::CustodyNotPermitted => Some(Self::CustodyNotPermitted),
            ProblemCode::MandateRefused => Some(Self::MandateRefused),
            ProblemCode::MandateUnavailable => Some(Self::MandateUnavailable),
            ProblemCode::ProfileNotAuthorized => Some(Self::ProfileNotAuthorized),
            ProblemCode::ResourceNotFound => Some(Self::ResourceNotFound),
            ProblemCode::CustodyQuotaExceeded
            | ProblemCode::DocumentGrantExpiryOutOfRange
            | ProblemCode::DocumentGrantIssuerUnknown
            | ProblemCode::DocumentPolicyUnknown
            | ProblemCode::DocumentVersionNotReleasable
            | ProblemCode::DocumentContentTypeNotAllowed
            | ProblemCode::DocumentTooLarge
            | ProblemCode::IdempotencyClosingLimitExceeded
            | ProblemCode::IdempotencyExpired
            | ProblemCode::IdempotencyKeyInvalid
            | ProblemCode::IdempotencyKeyReused
            | ProblemCode::OperatorErasureDiscardRefused
            | ProblemCode::OperatorGenerationMismatch
            | ProblemCode::OperatorNotDeadLettered
            | ProblemCode::OperatorNotRecoverable
            | ProblemCode::RequestBodyTooLarge
            | ProblemCode::RequestInvalid
            | ProblemCode::RequestMethodNotAllowed
            | ProblemCode::RequestNotFound
            | ProblemCode::RequestUnprocessable
            | ProblemCode::RequestUnsupportedMediaType
            | ProblemCode::ServiceUnavailable
            | ProblemCode::UploadContentTypeMismatch
            | ProblemCode::UploadDigestMismatch
            | ProblemCode::UploadExpired
            | ProblemCode::UploadFinalized
            | ProblemCode::UploadLengthMismatch => None,
        }
    }
}

/// A problem code that is not a refusal of authority. The only way to build
/// one is [`PlainProblem::new`], which refuses a code [`RefusalCode::of`]
/// maps, so a refusal cannot be answered without the check it failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlainProblem(ProblemCode);

impl PlainProblem {
    /// `problem` as a plain problem, or `None` when it is a refusal code.
    #[must_use]
    pub fn new(problem: ProblemCode) -> Option<Self> {
        match RefusalCode::of(problem) {
            None => Some(Self(problem)),
            Some(_) => None,
        }
    }

    /// The problem the caller is answered with.
    #[must_use]
    pub const fn problem(self) -> ProblemCode {
        self.0
    }
}

/// Why an operation answered a problem.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceError {
    /// A problem that is not a refusal of authority: validation, a conflict,
    /// an idempotency answer, or an outage. A refusal code is built as
    /// `Refused`.
    Problem(PlainProblem),
    /// A refusal of authority, with the check it failed.
    Refused {
        code: RefusalCode,
        check: FailedCheck,
    },
    /// The verifier could not reach or use its key source. The caller is
    /// answered `service.unavailable`, and the operator's record names the
    /// check.
    KeySourceUnavailable,
    /// The item an operator acts on is no longer at the generation the
    /// request names. The answer names the current one.
    GenerationMismatch { current: u64 },
}

impl ServiceError {
    /// A refusal that conceals a target the caller may not see: the row is
    /// absent or foreign, and the answer does not say which.
    #[must_use]
    pub const fn concealed(check: FailedCheck) -> Self {
        Self::Refused {
            code: RefusalCode::ResourceNotFound,
            check,
        }
    }

    /// A refusal of a caller that sees the target but may not act on it.
    #[must_use]
    pub const fn not_authorized(check: FailedCheck) -> Self {
        Self::Refused {
            code: RefusalCode::ProfileNotAuthorized,
            check,
        }
    }

    /// A refusal to place a document in custody.
    #[must_use]
    pub const fn custody(check: FailedCheck) -> Self {
        Self::Refused {
            code: RefusalCode::CustodyNotPermitted,
            check,
        }
    }

    /// A refusal of a credential or of the identity claims it carries.
    #[must_use]
    pub const fn unauthenticated(check: FailedCheck) -> Self {
        Self::Refused {
            code: RefusalCode::AuthenticationRefused,
            check,
        }
    }

    /// The problem the caller is answered with.
    #[must_use]
    pub const fn problem(&self) -> ProblemCode {
        match self {
            Self::Problem(problem) => problem.problem(),
            Self::Refused { code, .. } => code.problem(),
            Self::KeySourceUnavailable => ProblemCode::ServiceUnavailable,
            Self::GenerationMismatch { .. } => ProblemCode::OperatorGenerationMismatch,
        }
    }

    /// The check this answer failed, when it is a refusal.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub const fn failed_check(&self) -> Option<FailedCheck> {
        match self {
            Self::Problem(_) | Self::GenerationMismatch { .. } => None,
            Self::Refused { check, .. } => Some(*check),
            Self::KeySourceUnavailable => Some(FailedCheck::KeySourceUnavailable),
        }
    }
}

impl From<ProblemCode> for ServiceError {
    /// A problem that is not a refusal. A refusal code reaching this
    /// conversion has no check to record, which is a defect in the caller:
    /// it is logged and answered `service.unavailable`, never as a refusal
    /// the operator cannot account for.
    fn from(problem: ProblemCode) -> Self {
        if let Some(plain) = PlainProblem::new(problem) {
            return Self::Problem(plain);
        }
        tracing::error!(
            code = problem.code(),
            "a refusal was built without the check it failed"
        );
        Self::Problem(PlainProblem(ProblemCode::ServiceUnavailable))
    }
}

/// The answer to a custody placement the policy refused. Every refusal of
/// [`place_custody`] is one of the caller's profile or request naming custody
/// it may not place, so the check is the operation.
fn custody_refusal(problem: ProblemCode) -> ServiceError {
    match RefusalCode::of(problem) {
        Some(RefusalCode::CustodyNotPermitted) => ServiceError::custody(FailedCheck::Operation),
        Some(_) | None => problem.into(),
    }
}

/// Log a failure the caller is answered `service.unavailable` for.
fn unavailable(stage: &'static str, error: &dyn std::fmt::Display) -> ServiceError {
    tracing::error!(stage, error = %error, "a document operation failed");
    ServiceError::Problem(PlainProblem(ProblemCode::ServiceUnavailable))
}

fn timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The columns [`Record::from_row`] reads, by name.
const RECORD_COLUMNS: &str = "document.document_id, document.policy_id, document.policy_version,
    document.policy_digest, document.custodian_issuer, document.custodian_sign_in_issuer,
    document.custodian_subject, document.custodian_kind,
    document.represented_principal_subject, document.label,
    document.party_register, document.party,
    document.created_at, version.version_id, version.upload_id, version.upload_state,
    version.upload_expires_at, version.upload_expires_at <= now() AS upload_lapsed,
    version.verification_state, version.eligibility, version.media_type,
    version.expected_digest, version.length, version.reserved_at, version.finalized_at,
    version.actor_issuer, version.actor_sign_in_issuer, version.actor_subject, version.actor_kind,
    version.verified_binding_digest,
    version.verified_digest, version.verified_media_type, version.computed_digest,
    version.object_id, version.erasure_state";
const RECORD_FROM: &str = "documents_documents AS document
    JOIN documents_versions AS version ON version.document_id = document.document_id";

fn parse_upload(text: &str) -> Option<UploadState> {
    match text {
        "reserved" => Some(UploadState::Reserved),
        "finalized" => Some(UploadState::Finalized),
        "expired" => Some(UploadState::Expired),
        _ => None,
    }
}

fn parse_verification(text: &str) -> Option<VerificationState> {
    match text {
        "pending" => Some(VerificationState::Pending),
        "approved" => Some(VerificationState::Approved),
        "rejected" => Some(VerificationState::Rejected),
        _ => None,
    }
}

fn parse_erasure(text: &str) -> Option<ErasureState> {
    match text {
        "none" => Some(ErasureState::None),
        "pending" => Some(ErasureState::Pending),
        "erased" => Some(ErasureState::Erased),
        _ => None,
    }
}

fn parse_eligibility(text: &str) -> Option<Eligibility> {
    match text {
        "suspended" => Some(Eligibility::Suspended),
        "releasable" => Some(Eligibility::Releasable),
        _ => None,
    }
}

/// One document and its single version, as stored.
#[derive(Clone, Debug)]
struct Record {
    document_id: Uuid,
    policy_id: String,
    policy: PolicyBinding,
    custody: Custody,
    label: Option<String>,
    party_register: Option<String>,
    party: Option<Uuid>,
    created_at: DateTime<Utc>,
    version_id: Uuid,
    upload_id: Uuid,
    upload: UploadState,
    upload_expires_at: DateTime<Utc>,
    upload_lapsed: bool,
    status: DocumentStatus,
    media_type: String,
    expected_digest: String,
    length: u64,
    reserved_at: DateTime<Utc>,
    finalized_at: Option<DateTime<Utc>>,
    reserver_issuer: String,
    reserver_sign_in_issuer: Option<String>,
    reserver_subject: String,
    reserver_kind: ActorKind,
    verified_binding: Option<String>,
    verified_digest: Option<String>,
    verified_media_type: Option<String>,
    computed_digest: Option<String>,
    object_id: Option<Uuid>,
}

impl Record {
    fn from_row(row: &Row) -> Result<Self, String> {
        fn get<'a, T: tokio_postgres::types::FromSql<'a>>(
            row: &'a Row,
            name: &str,
        ) -> Result<T, String> {
            row.try_get(name).map_err(|error| error.to_string())
        }
        let text = |name: &str| get::<String>(row, name);
        let upload = parse_upload(&text("upload_state")?).ok_or("an unknown upload state")?;
        let status = DocumentStatus::derive(
            parse_erasure(&text("erasure_state")?).ok_or("an unknown erasure state")?,
            upload,
            parse_verification(&text("verification_state")?)
                .ok_or("an unknown verification state")?,
            parse_eligibility(&text("eligibility")?).ok_or("an unknown eligibility")?,
        );
        let length: i64 = get(row, "length")?;
        Ok(Self {
            document_id: get(row, "document_id")?,
            policy_id: text("policy_id")?,
            policy: PolicyBinding {
                id: LocalId::new(text("policy_id")?).map_err(|error| error.to_string())?,
                version: text("policy_version")?,
                digest: Digest::new(text("policy_digest")?).map_err(|error| error.to_string())?,
            },
            custody: Custody {
                issuer: text("custodian_issuer")?,
                sign_in_issuer: get(row, "custodian_sign_in_issuer")?,
                subject: text("custodian_subject")?,
                kind: ActorKind::from_str_exact(&text("custodian_kind")?)
                    .ok_or("an unknown custodian kind")?,
                represented_principal: get(row, "represented_principal_subject")?,
            },
            label: get(row, "label")?,
            party_register: get(row, "party_register")?,
            party: get(row, "party")?,
            created_at: get(row, "created_at")?,
            version_id: get(row, "version_id")?,
            upload_id: get(row, "upload_id")?,
            upload,
            upload_expires_at: get(row, "upload_expires_at")?,
            upload_lapsed: get(row, "upload_lapsed")?,
            status,
            media_type: text("media_type")?,
            expected_digest: text("expected_digest")?,
            length: u64::try_from(length).map_err(|error| error.to_string())?,
            reserved_at: get(row, "reserved_at")?,
            finalized_at: get(row, "finalized_at")?,
            reserver_issuer: text("actor_issuer")?,
            reserver_sign_in_issuer: get(row, "actor_sign_in_issuer")?,
            reserver_subject: text("actor_subject")?,
            reserver_kind: ActorKind::from_str_exact(&text("actor_kind")?)
                .ok_or("an unknown reserving actor kind")?,
            verified_binding: get(row, "verified_binding_digest")?,
            verified_digest: get(row, "verified_digest")?,
            verified_media_type: get(row, "verified_media_type")?,
            computed_digest: get(row, "computed_digest")?,
            object_id: get(row, "object_id")?,
        })
    }

    fn reserver(&self) -> Principal<'_> {
        Principal {
            issuer: &self.reserver_issuer,
            sign_in_issuer: self.reserver_sign_in_issuer.as_deref(),
            subject: &self.reserver_subject,
            kind: self.reserver_kind,
        }
    }

    fn reserved_by(&self, caller: &Caller) -> bool {
        caller.is_principal(self.reserver())
    }

    fn cursor(&self) -> Cursor {
        Cursor {
            at: self.created_at,
            id: self.document_id,
        }
    }

    /// The digest of the content this version may release under
    /// `verifier_binding`: a `ready` version whose approval is bound to its
    /// computed digest, its media type, and that verifier binding.
    fn releasable_digest(&self, verifier_binding: &str) -> Option<&str> {
        let computed = self.computed_digest.as_deref()?;
        let bound = self.status.is_releasable()
            && self.verified_binding.as_deref() == Some(verifier_binding)
            && self.verified_digest.as_deref() == Some(computed)
            && self.verified_media_type.as_deref() == Some(self.media_type.as_str());
        (bound && digest_hex(computed).is_some()).then_some(computed)
    }

    fn view(&self, status: DocumentStatus, access: Access) -> Result<DocumentView, String> {
        Ok(DocumentView {
            id: self.document_id.to_string(),
            policy: self.policy.clone(),
            custodian: CustodianRef {
                sign_in_issuer: self
                    .custody
                    .sign_in_issuer
                    .clone()
                    .map(ExternalId::new)
                    .transpose()
                    .map_err(|error| error.to_string())?,
                subject: ExternalId::new(self.custody.subject.clone())
                    .map_err(|error| error.to_string())?,
            },
            version: DocumentVersionView {
                id: self.version_id.to_string(),
                status,
                media_type: self.media_type.clone(),
                expected_digest: Digest::new(self.expected_digest.clone())
                    .map_err(|error| error.to_string())?,
                length: self.length,
                reserved_at: timestamp(self.reserved_at),
                finalized_at: self.finalized_at.map(timestamp),
            },
            label: self.label.clone(),
            party: self
                .party
                .filter(|_| access.reserving_service || access.representative)
                .map(|id| id.to_string()),
            actions: access.actions(status),
        })
    }
}

/// One verified party selection and the policies covered by this request's
/// mandate checks. The register is the audience frozen at reservation.
pub(crate) struct Representative {
    pub register: String,
    pub party: Uuid,
    pub policies: Vec<String>,
}

/// Parsed path identifiers, including a missing value for a malformed id.
/// The mandate decision takes precedence over path and query refusals.
#[derive(Clone, Copy)]
pub(crate) enum ReadTarget {
    List,
    Read(Option<Uuid>),
    Download(Option<Uuid>, Option<Uuid>),
}

impl ReadTarget {
    pub(crate) fn operation(self) -> MandateOperation {
        match self {
            Self::List => MandateOperation::List,
            Self::Read(_) => MandateOperation::Read,
            Self::Download(_, _) => MandateOperation::Download,
        }
    }
}

impl Representative {
    fn access(&self, register: Option<&str>, party: Option<Uuid>, policy: &str) -> Access {
        Access {
            representative: register == Some(self.register.as_str())
                && party == Some(self.party)
                && self.policies.iter().any(|id| id == policy),
            ..Access::default()
        }
    }
}

/// What one caller is to one stored document, all things considered.
#[derive(Clone, Copy, Debug, Default)]
struct Access {
    standing: Standing,
    representative: bool,
    /// A reserving service may itself be the custodian.
    reserving_service: bool,
    /// The caller holds an active grant on the exact version, its profile
    /// is one of the policy's recipient profiles, and the version is
    /// releasable now.
    released_by_grant: bool,
}

impl Access {
    fn granted(self) -> bool {
        self.released_by_grant || self.representative
    }

    fn listed(self) -> bool {
        self.standing.sees() || self.representative
    }

    fn sees(self) -> bool {
        self.listed() || self.released_by_grant
    }

    fn actions(self, status: DocumentStatus) -> Vec<DocumentAction> {
        allowed_actions(self.standing, status, self.granted())
    }
}

/// The digest an idempotency key is stored under: the key scoped to the
/// caller's issuer, subject and actor kind and to the operation, and to the
/// issuer a person signs in with when the token names another one.
fn key_digest(caller: &Caller, operation: &str, key: &str) -> String {
    let mut hasher = Sha256::new();
    let parts = [
        caller.issuer.as_str(),
        caller.subject.as_str(),
        caller.kind.as_str(),
        operation,
        key,
    ];
    for part in parts.into_iter().chain(caller.other_sign_in_issuer()) {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    hex::encode(hasher.finalize())
}

/// The digest of a request body in canonical JSON.
fn request_digest(body: &impl serde::Serialize) -> Result<String, ServiceError> {
    let value =
        serde_json::to_value(body).map_err(|error| unavailable("request digest", &error))?;
    let canonical =
        canonicalize_json(&value).map_err(|error| unavailable("request digest", &error))?;
    Ok(hex::encode(Sha256::digest(canonical)))
}

/// How many keys one caller may close within [`CLOSING_WINDOW_SECONDS`]. A
/// closed key is a row that stays for ever, so nobody may write them without
/// end. A caller that cancels more waits, and every earlier request of its
/// keys stays answered.
const CLOSED_KEYS_PER_WINDOW: i64 = 100;
/// The sliding time that limit counts over. `Retry-After` names it.
pub(crate) const CLOSING_WINDOW_SECONDS: u32 = 60;

/// Refuse another closed key while `closed_by` has reached the limit. The lock
/// keeps two closings of one caller from counting the same rows.
async fn check_closing_limit(
    transaction: &tokio_postgres::Transaction<'_>,
    closed_by: &str,
) -> Result<(), ServiceError> {
    transaction
        .execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 2))",
            &[&closed_by],
        )
        .await
        .map_err(|error| unavailable("closing limit lock", &error))?;
    let recent: i64 = transaction
        .query_one(
            "SELECT count(*) FROM documents_idempotency
              WHERE closed_by = $1
                AND created_at > clock_timestamp() - make_interval(secs => $2)",
            &[&closed_by, &f64::from(CLOSING_WINDOW_SECONDS)],
        )
        .await
        .and_then(|row| row.try_get(0))
        .map_err(|error| unavailable("closing limit count", &error))?;
    if recent >= CLOSED_KEYS_PER_WINDOW {
        return Err(ProblemCode::IdempotencyClosingLimitExceeded.into());
    }
    Ok(())
}

/// What an idempotency key already records.
enum Replay {
    /// The key is new; the operation runs and records it.
    Fresh,
    /// The same request already ran and created this resource.
    Repeat(Uuid),
}

/// The row an idempotency key left.
struct SpentKey {
    request: String,
    /// `None` for a key its caller closed before it created anything.
    resource: Option<Uuid>,
    expired: bool,
}

/// Read `key` inside `transaction`, holding a lock on it until the
/// transaction ends so two requests under one key cannot both run.
async fn spent_key(
    transaction: &tokio_postgres::Transaction<'_>,
    key: &str,
) -> Result<Option<SpentKey>, ServiceError> {
    transaction
        .execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 1))",
            &[&key],
        )
        .await
        .map_err(|error| unavailable("idempotency lock", &error))?;
    let row = transaction
        .query_opt(
            "SELECT request_digest, resource_id, expires_at <= transaction_timestamp()
               FROM documents_idempotency WHERE key_digest = $1",
            &[&key],
        )
        .await
        .map_err(|error| unavailable("idempotency read", &error))?;
    row.map(|row| {
        Ok(SpentKey {
            request: row.try_get(0)?,
            resource: row.try_get(1)?,
            expired: row.try_get(2)?,
        })
    })
    .transpose()
    .map_err(|error: tokio_postgres::Error| unavailable("idempotency decode", &error))
}

/// Look up `key` for the operation it names. A key past its retention or
/// closed by its caller is `idempotency.expired`; a key that names another
/// request is `idempotency.key-reused`.
async fn replay(
    transaction: &tokio_postgres::Transaction<'_>,
    key: &str,
    request: &str,
) -> Result<Replay, ServiceError> {
    let Some(spent) = spent_key(transaction, key).await? else {
        return Ok(Replay::Fresh);
    };
    let resource = spent
        .resource
        .filter(|_| !spent.expired)
        .ok_or(ProblemCode::IdempotencyExpired)?;
    if spent.request != request {
        return Err(ProblemCode::IdempotencyKeyReused.into());
    }
    Ok(Replay::Repeat(resource))
}

/// What an idempotency key is spent on.
enum Spending<'a> {
    Created(Uuid),
    ClosedBy(&'a str),
}

/// Record what `key` is spent on. A replay is answered for the retention
/// period; after it the row stays, holding only digests and the resource id,
/// so the key stays spent and answers `idempotency.expired`.
async fn record_key(
    transaction: &tokio_postgres::Transaction<'_>,
    key: &str,
    request: &str,
    spending: Spending<'_>,
    days: i32,
) -> Result<(), ServiceError> {
    let (resource, closed_by) = match spending {
        Spending::Created(resource) => (Some(resource), None),
        Spending::ClosedBy(caller) => (None, Some(caller)),
    };
    transaction
        .execute(
            "INSERT INTO documents_idempotency
                 (key_digest, request_digest, resource_id, closed_by, created_at, expires_at)
             VALUES ($1, $2, $3, $4, transaction_timestamp(),
                     transaction_timestamp() + make_interval(days => $5))",
            &[&key, &request, &resource, &closed_by, &days],
        )
        .await
        .map_err(|error| unavailable("idempotency insert", &error))?;
    Ok(())
}

/// A reservation the content route found.
struct Reservation {
    record: Record,
}

/// Where accepted content is held until the finalizing transaction.
enum Stored {
    Database(Vec<u8>),
    Object(Uuid),
}

impl DocumentService {
    #[must_use]
    pub fn new(
        store: PostgresStore,
        project: Arc<DocumentsProject>,
        storage: Arc<ContentStorage>,
        jobs: JobTable,
        audit: DocumentsAudit,
        settings: ServiceSettings,
        hooks: ActivatedHooks,
    ) -> Self {
        Self {
            store,
            project,
            storage,
            jobs,
            audit,
            call_context: None,
            representative: None,
            settings,
            hooks,
            verification_wake: Arc::new(Notify::new()),
        }
    }

    /// This service with `audit` as its journal, so a suite can prove a
    /// request whose audit entry cannot be written is refused.
    #[cfg(feature = "postgres-test")]
    #[must_use]
    pub fn with_audit(&self, audit: DocumentsAudit) -> Self {
        self.with_request_audit(audit, None, None)
    }

    pub(crate) fn for_request(
        self: Arc<Self>,
        context: Option<VerifiedCallContext>,
        representative: Option<(Representative, Vec<Mandate>)>,
    ) -> Result<Arc<Self>, ServiceError> {
        if context.is_none() && representative.is_none() {
            return Ok(self);
        }
        let context = context
            .as_ref()
            .map(|context| self.audit.call_context(context))
            .transpose()
            .map_err(|error| unavailable("audit call context", &error))?;
        Ok(Arc::new(self.with_request_audit(
            self.audit.clone(),
            context,
            representative,
        )))
    }

    fn with_request_audit(
        &self,
        audit: DocumentsAudit,
        call_context: Option<CallContextAudit>,
        representative: Option<(Representative, Vec<Mandate>)>,
    ) -> Self {
        Self {
            store: self.store.clone(),
            project: Arc::clone(&self.project),
            storage: Arc::clone(&self.storage),
            jobs: self.jobs.clone(),
            audit,
            call_context,
            representative,
            settings: self.settings.clone(),
            hooks: self.hooks.clone(),
            verification_wake: Arc::clone(&self.verification_wake),
        }
    }

    /// What this service signals when an upload enqueues a verification
    /// job. It holds one permit while no worker waits, so a job enqueued
    /// while the worker drains is run by its next drain.
    #[must_use]
    pub fn verification_wake(&self) -> Arc<Notify> {
        Arc::clone(&self.verification_wake)
    }

    /// The in-flight byte budget this service and content verification
    /// share.
    #[must_use]
    pub fn budget(&self) -> &TransferBudget {
        &self.settings.budget
    }

    fn actor_reference(&self, caller: &Caller) -> Result<String, ServiceError> {
        self.audit
            .actor_reference(&caller.issuer, &caller.subject, caller.kind)
            .map_err(|error| unavailable("audit actor reference", &error))
    }

    async fn begin(
        &self,
        event: &'static str,
        record: Value,
    ) -> Result<registry_platform_audit::AuditRequest, ServiceError> {
        self.audit
            .begin_with_context(event, record, self.call_context.as_ref())
            .await
            .map_err(|error| unavailable("audit request", &error))
    }

    async fn finish<T>(
        audit: registry_platform_audit::AuditRequest,
        event: &'static str,
        result: &Result<T, ServiceError>,
        success: Value,
    ) -> Result<(), ServiceError> {
        let record = match result {
            Ok(_) => success,
            Err(problem) => json!({
                "event": event,
                "outcome": "refused",
                "code": problem.problem().code(),
            }),
        };
        audit
            .finish(record)
            .await
            .map_err(|error| unavailable("audit response", &error))
    }

    pub(crate) fn register_audiences(&self) -> &BTreeMap<LocalId, ExternalId> {
        &self.settings.register_audiences
    }

    pub(crate) fn document_policies(&self) -> &BTreeMap<LocalId, DocumentPolicy> {
        &self.project.document_policies
    }

    /// The policy a stored document names, if the deployed project still
    /// declares it. A document whose policy is gone is shown to nobody.
    fn policy(&self, id: &str) -> Option<&DocumentPolicy> {
        let policy = self
            .project
            .document_policies
            .iter()
            .find(|(key, _)| key.as_str() == id)
            .map(|(_, policy)| policy);
        if policy.is_none() {
            tracing::warn!(
                policy = id,
                "a stored document names a policy the deployed project does not declare; access was denied"
            );
        }
        policy
    }

    async fn client(&self) -> Result<deadpool_postgres::Client, ServiceError> {
        self.store
            .client()
            .await
            .map_err(|error| unavailable("database connection", &error))
    }

    /// A protected request is admitted only while this runtime's package
    /// remains active. Mutations additionally fence their own transaction.
    pub(crate) async fn admit(&self) -> Result<(), ServiceError> {
        self.store
            .admit()
            .await
            .map_err(|error| unavailable("package admission", &error))
    }

    async fn record_in<C: tokio_postgres::GenericClient>(
        client: &C,
        document_id: Uuid,
    ) -> Result<Option<Record>, ServiceError> {
        client
            .query_opt(
                &format!(
                    "SELECT {RECORD_COLUMNS} FROM {RECORD_FROM} WHERE document.document_id = $1"
                ),
                &[&document_id],
            )
            .await
            .map_err(|error| unavailable("document read", &error))?
            .map(|row| {
                Record::from_row(&row).map_err(|error| unavailable("document decode", &error))
            })
            .transpose()
    }

    /// Whether `caller`, by issuer, subject, and actor kind, holds an
    /// active grant on `version_id`, checked over `client`.
    async fn holds_grant_in<C: tokio_postgres::GenericClient>(
        client: &C,
        caller: &Caller,
        version_id: Uuid,
    ) -> Result<bool, ServiceError> {
        let row = client
            .query_one(
                "SELECT EXISTS (
                     SELECT 1 FROM documents_grants
                      WHERE version_id = $1 AND grantee_issuer = $2 AND grantee_subject = $3
                        AND grantee_kind = $4 AND revoked_at IS NULL AND expires_at > now()
                        AND (grantee_sign_in_issuer = $5
                             OR (grantee_sign_in_issuer IS NULL AND $6)))",
                &[
                    &version_id,
                    &caller.issuer,
                    &caller.subject,
                    &caller.kind.as_str(),
                    &caller.sign_in_issuer(),
                    &caller.opens_grant_without_sign_in_issuer(),
                ],
            )
            .await
            .map_err(|error| unavailable("grant read", &error))?;
        row.try_get(0)
            .map_err(|error| unavailable("grant decode", &error))
    }

    /// Decide what `caller` is to `record`, reusing `client` when a grant
    /// lookup is required.
    async fn access_in<C: tokio_postgres::GenericClient>(
        &self,
        client: &C,
        caller: &Caller,
        record: &Record,
    ) -> Result<Access, ServiceError> {
        if let Some((scope, _)) = &self.representative {
            return Ok(scope.access(
                record.party_register.as_deref(),
                record.party,
                &record.policy_id,
            ));
        }
        let Some(policy) = self.policy(&record.policy_id) else {
            return Ok(Access::default());
        };
        let standing = standing(policy, &record.custody, record.reserver(), caller);
        let released_by_grant = !standing.custodian
            && registry_documents_core::is_recipient(policy, caller)
            && record
                .releasable_digest(&self.settings.verifier_binding)
                .is_some()
            && Self::holds_grant_in(client, caller, record.version_id).await?;
        Ok(Access {
            standing,
            representative: false,
            reserving_service: caller.kind == ActorKind::Service && record.reserved_by(caller),
            released_by_grant,
        })
    }

    /// The view `access` shows of `record`. A version approved under
    /// another verifier binding, or whose approval names other content, is
    /// shown `suspended`: it is not releasable now.
    fn present(&self, record: &Record, access: Access) -> Result<DocumentView, ServiceError> {
        let mut status = record.status;
        if status.is_releasable()
            && record
                .releasable_digest(&self.settings.verifier_binding)
                .is_none()
        {
            status = DocumentStatus::Suspended;
        }
        record
            .view(status, access)
            .map_err(|error| unavailable("document decode", &error))
    }

    /// The policies `caller` may place documents under, by id.
    #[must_use]
    pub fn placeable_policies(&self, caller: &Caller) -> DocumentPolicyList {
        let items = self
            .project
            .document_policies
            .iter()
            .filter(|(_, policy)| policy.custody_profiles.contains(&caller.profile_id))
            .map(|(id, policy)| {
                let restrictions = &policy.mandatory_restrictions;
                DocumentPolicyView {
                    id: id.clone(),
                    version: policy.version.clone(),
                    label: policy.label.as_str().to_owned(),
                    maximum_document_bytes: restrictions.maximum_document_bytes.get(),
                    allowed_content_types: restrictions.allowed_content_types.as_slice().to_vec(),
                    grant_expiry_hours: restrictions.grant_expiry_hours.get(),
                    maximum_grant_expiry_hours: restrictions.maximum_grant_expiry_hours.get(),
                }
            })
            .collect();
        DocumentPolicyList { items }
    }

    /// Read a reservation under its exact original request. The read holds
    /// the same admission fence and idempotency lock as the write.
    pub async fn reservation_receipt(
        &self,
        caller: &Caller,
        key: &str,
        request: &ReserveDocumentRequest,
    ) -> Result<Receipt<ReservationView>, ServiceError> {
        self.process_reservation(caller, key, request, true).await
    }

    /// Close `key` so that it never reserves anything, or answer with the
    /// reservation it already made. Only the key, its caller and the request
    /// decide: a policy that no longer admits the request cannot keep the
    /// caller from closing it.
    pub async fn settle_reservation(
        &self,
        caller: &Caller,
        key: &str,
        request: &ReserveDocumentRequest,
    ) -> Result<Settlement<ReservationView>, ServiceError> {
        let event = UPLOAD_RESERVATION_EVENT;
        let audit = self
            .begin(
                event,
                json!({
                    "event": event,
                    "settlement": true,
                    "actor": self.actor_reference(caller)?,
                    "profile": caller.profile_id,
                    "policyId": checked(LocalId::new(request.policy_id.as_str()).ok()),
                }),
            )
            .await?;
        let result = async {
            let key = key_digest(caller, RESERVE_OPERATION, key);
            let Some(document_id) = self
                .close_key(caller, &key, &request_digest(request)?)
                .await?
            else {
                return Ok(Settlement::Closed);
            };
            let client = self.client().await?;
            let record = Self::record_in(&**client, document_id)
                .await?
                .ok_or_else(|| {
                    unavailable("idempotency replay", &"the recorded document is missing")
                })?;
            self.reservation_view_in(&**client, caller, &record)
                .await
                .map(Settlement::Found)
        }
        .await;
        let success = match &result {
            Ok(Settlement::Found(view)) => json!({
                "event": event,
                "outcome": "receipt-found",
                "documentId": view.document.id,
                "versionId": view.document.version.id,
            }),
            _ => json!({"event": event, "outcome": "key-closed"}),
        };
        Self::finish(audit, event, &result, success).await?;
        result
    }

    /// Spend `key` on nothing, or answer the resource it already created.
    /// The lock is the one the write takes, so a write under way ends first
    /// and one that comes later finds the key closed.
    /// Only a key that this closes counts against the caller's limit.
    async fn close_key(
        &self,
        caller: &Caller,
        key: &str,
        request: &str,
    ) -> Result<Option<Uuid>, ServiceError> {
        let closed_by = self.actor_reference(caller)?;
        let days = i32::try_from(self.settings.idempotency_days)
            .map_err(|error| unavailable("idempotency retention", &error))?;
        let mut client = self.client().await?;
        let transaction = client
            .transaction()
            .await
            .map_err(|error| unavailable("settlement transaction", &error))?;
        self.store
            .fence(&transaction)
            .await
            .map_err(|error| unavailable("settlement package admission", &error))?;
        let resource = match spent_key(&transaction, key).await? {
            Some(spent) if spent.request != request => {
                return Err(ProblemCode::IdempotencyKeyReused.into())
            }
            Some(spent) if spent.expired && spent.resource.is_some() => {
                return Err(ProblemCode::IdempotencyExpired.into())
            }
            Some(spent) => spent.resource,
            None => {
                check_closing_limit(&transaction, &closed_by).await?;
                let spending = Spending::ClosedBy(&closed_by);
                record_key(&transaction, key, request, spending, days).await?;
                None
            }
        };
        transaction
            .commit()
            .await
            .map_err(|error| unavailable("settlement commit", &error))?;
        Ok(resource)
    }

    /// Reserve one document and the upload of its single version, under
    /// the idempotency key `key`. Custody, size, media type, and the
    /// custodian's quota are refused here, before any byte moves. The
    /// quota is counted and the reservation written under one lock per
    /// custodian and policy, so concurrent reservations cannot pass it
    /// together. A repeated key re-runs authorization and answers with the
    /// reservation the first request made.
    pub async fn reserve(
        &self,
        caller: &Caller,
        key: &str,
        request: &ReserveDocumentRequest,
    ) -> Result<ReservationView, ServiceError> {
        match self
            .process_reservation(caller, key, request, false)
            .await?
        {
            Receipt::Found(view) => Ok(view),
            Receipt::Absent => Err(unavailable("reservation", &"missing creation result")),
        }
    }

    async fn process_reservation(
        &self,
        caller: &Caller,
        key: &str,
        request: &ReserveDocumentRequest,
        lookup_only: bool,
    ) -> Result<Receipt<ReservationView>, ServiceError> {
        let reference = self.actor_reference(caller)?;
        let audit = self
            .begin(
                UPLOAD_RESERVATION_EVENT,
                json!({
                    "event": UPLOAD_RESERVATION_EVENT,
                    "lookupOnly": lookup_only,
                    "actor": reference,
                    "profile": caller.profile_id,
                    "policyId": checked(LocalId::new(request.policy_id.as_str()).ok()),
                    "length": request.length,
                    "mediaType": checked(ContentType::new(request.media_type.as_str()).ok()),
                }),
            )
            .await?;
        let result = self.reserve_inner(caller, key, request, lookup_only).await;
        let success = match &result {
            Ok(Receipt::Absent) => {
                json!({"event":UPLOAD_RESERVATION_EVENT,"outcome":"receipt-absent"})
            }
            Ok(Receipt::Found(view)) => json!({
                "event": UPLOAD_RESERVATION_EVENT,
                "outcome": if lookup_only { "receipt-found" } else { "reserved" },
                "documentId": view.document.id,
                "versionId": view.document.version.id,
            }),
            Err(_) => Value::Null,
        };
        Self::finish(audit, UPLOAD_RESERVATION_EVENT, &result, success).await?;
        result
    }

    async fn reserve_inner(
        &self,
        caller: &Caller,
        key: &str,
        request: &ReserveDocumentRequest,
        lookup_only: bool,
    ) -> Result<Receipt<ReservationView>, ServiceError> {
        let admitted = admit_reservation(
            &self.project,
            ReservationAsk {
                policy_id: &request.policy_id,
                declared_length: request.length,
                media_type: &request.media_type,
            },
        )?;
        let (party_register, party) = if let Some(value) = request.party.as_deref() {
            let rule = admitted
                .policy
                .representation
                .as_ref()
                .filter(|_| caller.kind == ActorKind::Service)
                .ok_or(ProblemCode::RequestInvalid)?;
            let party = Uuid::parse_str(value)
                .ok()
                .filter(|id| id.to_string() == value)
                .ok_or(ProblemCode::RequestInvalid)?;
            let audience = self
                .settings
                .register_audiences
                .get(&rule.register)
                .ok_or_else(|| unavailable("reservation", &"the policy register is unbound"))?;
            (Some(audience.as_str()), Some(party))
        } else {
            (None, None)
        };
        let custody = place_custody(
            admitted.policy,
            caller,
            CustodyAsk {
                subject: request
                    .custodian
                    .as_ref()
                    .map(|custodian| custodian.subject.as_str()),
                sign_in_issuer: request
                    .custodian
                    .as_ref()
                    .and_then(|custodian| custodian.sign_in_issuer.as_ref())
                    .map(ExternalId::as_str),
                sign_in_issuer_required: self.settings.verifies_call_contexts,
                issuing_institution: request.issuing_institution.as_ref().map(ExternalId::as_str),
            },
        )
        .map_err(custody_refusal)?;
        let binding = admitted
            .policy
            .binding(admitted.policy_id)
            .map_err(|error| unavailable("policy binding", &error))?;
        let grace = i32::try_from(
            admitted
                .policy
                .mandatory_restrictions
                .cleanup_grace_hours
                .get(),
        )
        .map_err(|error| unavailable("upload window", &error))?;
        let days = i32::try_from(self.settings.idempotency_days)
            .map_err(|error| unavailable("idempotency retention", &error))?;
        let length = i64::try_from(request.length).map_err(|_| ProblemCode::DocumentTooLarge)?;
        let key = key_digest(caller, RESERVE_OPERATION, key);
        let digest = request_digest(request)?;
        let mut client = self.client().await?;
        let transaction = client
            .transaction()
            .await
            .map_err(|error| unavailable("reservation transaction", &error))?;
        self.store
            .fence(&transaction)
            .await
            .map_err(|error| unavailable("reservation package admission", &error))?;
        if let Replay::Repeat(document_id) = replay(&transaction, &key, &digest).await? {
            let record = Self::record_in(&*transaction, document_id)
                .await?
                .ok_or_else(|| {
                    unavailable("idempotency replay", &"the recorded document is missing")
                })?;
            transaction
                .commit()
                .await
                .map_err(|error| unavailable("reservation commit", &error))?;
            return self
                .reservation_view_in(&**client, caller, &record)
                .await
                .map(Receipt::Found);
        }
        // Never fall through to quota accounting, creation or event capture
        // on a read, even if a concurrent first request is still in flight.
        if lookup_only {
            return Ok(Receipt::Absent);
        }
        let lock = format!(
            "{}\n{}\n{}\n{}\n{}",
            custody.issuer,
            custody.sign_in_issuer.as_deref().unwrap_or_default(),
            custody.kind.as_str(),
            custody.subject,
            admitted.policy_id.as_str()
        );
        transaction
            .execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                &[&lock],
            )
            .await
            .map_err(|error| unavailable("quota lock", &error))?;
        // A removed reservation counts only when an upload attempt staged an
        // object for it: no other content reaches storage before the version
        // is finalized, and none is accepted after the removal.
        let held: i64 = transaction
            .query_one(
                "SELECT COALESCE(SUM(version.length), 0)::bigint
                   FROM documents_versions AS version
                   JOIN documents_documents AS document
                     ON document.document_id = version.document_id
                  WHERE document.custodian_issuer = $1 AND document.custodian_kind = $2
                    AND document.custodian_subject = $3 AND document.policy_id = $4
                    AND document.custodian_sign_in_issuer IS NOT DISTINCT FROM $5
                    AND version.erasure_state <> 'erased'
                    AND (version.upload_state = 'finalized'
                         OR (version.upload_state = 'reserved'
                             AND version.upload_expires_at > transaction_timestamp()
                             AND (version.erasure_state = 'none'
                                  OR EXISTS (SELECT 1 FROM documents_staged_objects AS staged
                                              WHERE staged.version_id = version.version_id))))",
                &[
                    &custody.issuer,
                    &custody.kind.as_str(),
                    &custody.subject,
                    &admitted.policy_id.as_str(),
                    &custody.sign_in_issuer,
                ],
            )
            .await
            .and_then(|row| row.try_get(0))
            .map_err(|error| unavailable("quota count", &error))?;
        check_custodian_quota(
            admitted.policy,
            u64::try_from(held).map_err(|error| unavailable("quota count", &error))?,
            request.length,
        )?;
        let document_id = Uuid::new_v4();
        let version_id = Uuid::new_v4();
        let upload_id = Uuid::new_v4();
        let label = request.label.as_ref().map(|label| label.as_str());
        transaction
            .execute(
                "INSERT INTO documents_documents
                     (document_id, policy_id, policy_version, policy_digest, custodian_issuer,
                      custodian_subject, custodian_kind, represented_principal_subject, label,
                      party_register, party, custodian_sign_in_issuer, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                         transaction_timestamp())",
                &[
                    &document_id,
                    &binding.id.as_str(),
                    &binding.version,
                    &binding.digest.as_str(),
                    &custody.issuer,
                    &custody.subject,
                    &custody.kind.as_str(),
                    &custody.represented_principal,
                    &label,
                    &party_register,
                    &party,
                    &custody.sign_in_issuer,
                ],
            )
            .await
            .map_err(|error| unavailable("document insert", &error))?;
        let institution = caller.institution.as_ref().map(ExternalId::as_str);
        transaction
            .execute(
                "INSERT INTO documents_versions
                     (version_id, document_id, upload_id, upload_state, verification_state,
                      eligibility, media_type, expected_digest, length, actor_issuer,
                      actor_subject, actor_kind, client_id, access_profile_id,
                      issuing_institution, actor_sign_in_issuer, reserved_at,
                      upload_expires_at)
                 VALUES ($1, $2, $3, 'reserved', 'pending', 'suspended', $4, $5, $6, $7, $8,
                         $9, $10, $11, $12, $13, transaction_timestamp(),
                         transaction_timestamp() + make_interval(hours => $14))",
                &[
                    &version_id,
                    &document_id,
                    &upload_id,
                    &admitted.media_type.as_str(),
                    &request.expected_digest.as_str(),
                    &length,
                    &caller.issuer,
                    &caller.subject,
                    &caller.kind.as_str(),
                    &caller.client_id,
                    &caller.profile_id.as_str(),
                    &institution,
                    &caller.other_sign_in_issuer(),
                    &grace,
                ],
            )
            .await
            .map_err(|error| unavailable("version insert", &error))?;
        record_key(
            &transaction,
            &key,
            &digest,
            Spending::Created(document_id),
            days,
        )
        .await?;
        let record = Self::record_in(&*transaction, document_id)
            .await?
            .ok_or_else(|| unavailable("reservation read", &"the reserved document is missing"))?;
        transaction
            .commit()
            .await
            .map_err(|error| unavailable("reservation commit", &error))?;
        self.reservation_view_in(&**client, caller, &record)
            .await
            .map(Receipt::Found)
    }

    async fn reservation_view_in<C: tokio_postgres::GenericClient>(
        &self,
        client: &C,
        caller: &Caller,
        record: &Record,
    ) -> Result<ReservationView, ServiceError> {
        let access = self.access_in(client, caller, record).await?;
        Ok(ReservationView {
            document: self.present(record, access)?,
            upload_path: upload_path(record.upload_id),
            upload_expires_at: timestamp(record.upload_expires_at),
        })
    }

    /// Accept the content of a reserved upload. The body is hashed while it
    /// is read, under the transfer budget and deadline, and cut off at the
    /// reserved length plus one byte; content that differs from the
    /// reserved length or digest keeps nothing. The version is finalized in
    /// one transaction with its verification job. Content sent again to a
    /// finalized upload answers with the document when it is the same
    /// content and `upload.finalized` when it differs.
    pub async fn put_content<S, E>(
        &self,
        caller: &Caller,
        upload_id: Uuid,
        content_type: Option<&str>,
        content_length: Option<u64>,
        body: S,
    ) -> Result<UploadOutcome, ServiceError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
    {
        let reference = self.actor_reference(caller)?;
        let audit = self
            .begin(
                UPLOAD_CONTENT_EVENT,
                json!({
                    "event": UPLOAD_CONTENT_EVENT,
                    "actor": reference,
                    "uploadId": upload_id.to_string(),
                }),
            )
            .await?;
        let result = async {
            let reservation = self.reservation(caller, upload_id).await?;
            let outcome = self
                .accept_content(caller, &reservation, content_type, content_length, body)
                .await?;
            Ok((reservation.record, outcome))
        }
        .await;
        let success = match &result {
            Ok((record, UploadOutcome::Accepted(_))) => json!({
                "event": UPLOAD_CONTENT_EVENT,
                "outcome": "finalized",
                "versionId": record.version_id.to_string(),
                "byteCount": record.length,
            }),
            Ok((record, UploadOutcome::Repeated(_))) => json!({
                "event": UPLOAD_CONTENT_EVENT,
                "outcome": "already-finalized",
                "versionId": record.version_id.to_string(),
                "byteCount": 0,
            }),
            Err(_) => Value::Null,
        };
        Self::finish(audit, UPLOAD_CONTENT_EVENT, &result, success).await?;
        result.map(|(_, outcome)| outcome)
    }

    /// The reservation `caller` made under `upload_id`. An upload another
    /// principal reserved answers as one that does not exist.
    async fn reservation(
        &self,
        caller: &Caller,
        upload_id: Uuid,
    ) -> Result<Reservation, ServiceError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                &format!("SELECT {RECORD_COLUMNS} FROM {RECORD_FROM} WHERE version.upload_id = $1"),
                &[&upload_id],
            )
            .await
            .map_err(|error| unavailable("reservation read", &error))?
            .ok_or_else(|| ServiceError::concealed(FailedCheck::Visibility))?;
        let record =
            Record::from_row(&row).map_err(|error| unavailable("reservation decode", &error))?;
        if !record.reserved_by(caller) {
            return Err(ServiceError::concealed(FailedCheck::Visibility));
        }
        Ok(Reservation { record })
    }

    async fn accept_content<S, E>(
        &self,
        caller: &Caller,
        reservation: &Reservation,
        content_type: Option<&str>,
        content_length: Option<u64>,
        body: S,
    ) -> Result<UploadOutcome, ServiceError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
    {
        let record = &reservation.record;
        let finalized = record.upload == UploadState::Finalized;
        // A removed document takes no content: its reservation answers as
        // lapsed.
        if !finalized
            && (record.upload == UploadState::Expired
                || record.upload_lapsed
                || record.status.is_erasing())
        {
            return Err(ProblemCode::UploadExpired.into());
        }
        if content_type != Some(record.media_type.as_str()) {
            return Err(if finalized {
                ProblemCode::UploadFinalized
            } else {
                ProblemCode::UploadContentTypeMismatch
            }
            .into());
        }
        match content_length {
            Some(length) if length > self.settings.ceiling => {
                return Err(ProblemCode::RequestBodyTooLarge.into())
            }
            Some(length) if length != record.length => {
                return Err(if finalized {
                    ProblemCode::UploadFinalized
                } else {
                    ProblemCode::UploadLengthMismatch
                }
                .into())
            }
            _ => {}
        }
        let Some(_permit) = self.settings.budget.try_reserve(record.length) else {
            tracing::warn!("the transfer budget is spent; the upload was refused");
            return Err(ProblemCode::ServiceUnavailable.into());
        };
        let deadline = self.settings.deadline.for_length(record.length);
        let body = match tokio::time::timeout(deadline, read_hashing(body, record.length)).await {
            Ok(Ok(body)) => body,
            Ok(Err(BodyRefusal::Longer | BodyRefusal::Shorter)) => {
                return Err(if finalized {
                    ProblemCode::UploadFinalized
                } else {
                    ProblemCode::UploadLengthMismatch
                }
                .into())
            }
            Ok(Err(BodyRefusal::Unreadable)) => return Err(ProblemCode::RequestInvalid.into()),
            Err(_) => {
                tracing::warn!("an upload body did not arrive within its transfer deadline");
                return Err(ProblemCode::ServiceUnavailable.into());
            }
        };
        let digest = body.digest();
        if finalized {
            return if record.computed_digest.as_deref() == Some(digest.as_str()) {
                Ok(UploadOutcome::Repeated(
                    self.current_view(caller, record.document_id).await?,
                ))
            } else {
                Err(ProblemCode::UploadFinalized.into())
            };
        }
        if digest != record.expected_digest {
            return Err(ProblemCode::UploadDigestMismatch.into());
        }
        let sha256 = body.sha256_hex;
        let stored = match self.storage.as_ref() {
            ContentStorage::Database { .. } => Stored::Database(body.bytes),
            ContentStorage::S3 { .. } => {
                Stored::Object(self.stage_object(record, &sha256, body.bytes).await?)
            }
        };
        let accepted = self.finalize(record, &digest, stored).await?;
        let view = self.current_view(caller, record.document_id).await?;
        Ok(if accepted {
            UploadOutcome::Accepted(view)
        } else {
            UploadOutcome::Repeated(view)
        })
    }

    async fn current_view_in<C: tokio_postgres::GenericClient>(
        &self,
        client: &C,
        caller: &Caller,
        document_id: Uuid,
    ) -> Result<DocumentView, ServiceError> {
        let record = Self::record_in(client, document_id)
            .await?
            .ok_or_else(|| unavailable("document read", &"the document is missing"))?;
        let access = self.access_in(client, caller, &record).await?;
        self.present(&record, access)
    }

    async fn current_view(
        &self,
        caller: &Caller,
        document_id: Uuid,
    ) -> Result<DocumentView, ServiceError> {
        let client = self.client().await?;
        self.current_view_in(&**client, caller, document_id).await
    }

    /// Write the content to its own fresh object, after committing the
    /// storage pin and the staged row that names it, so an object a failed
    /// attempt leaves behind stays findable under the storage it was written
    /// to. The bytes are moved into the store, never copied.
    async fn stage_object(
        &self,
        record: &Record,
        sha256: &str,
        bytes: Vec<u8>,
    ) -> Result<Uuid, ServiceError> {
        let object_id = Uuid::new_v4();
        let store = self
            .storage
            .object(object_id)
            .await
            .map_err(|error| unavailable("object storage", &error))?;
        let length =
            i64::try_from(record.length).map_err(|error| unavailable("object length", &error))?;
        let mut client = self.client().await?;
        {
            let transaction = client
                .transaction()
                .await
                .map_err(|error| unavailable("staged object transaction", &error))?;
            self.store
                .fence(&transaction)
                .await
                .map_err(|error| unavailable("upload package admission", &error))?;
            // The row is held until the staged row commits, so a removal sees
            // the content this attempt may store, or this attempt sees the
            // removal and stores nothing.
            let erasing: bool = transaction
                .query_one(
                    "SELECT erasure_state <> 'none' FROM documents_versions
                      WHERE version_id = $1 FOR SHARE",
                    &[&record.version_id],
                )
                .await
                .and_then(|row| row.try_get(0))
                .map_err(|error| unavailable("staged object removal check", &error))?;
            if erasing {
                return Err(ProblemCode::UploadExpired.into());
            }
            // The pin commits with the staged row, before any byte reaches
            // the bucket, so an object a failed first write leaves behind
            // keeps a restart on other storage refused.
            if !pin_storage(&*transaction, &self.storage)
                .await
                .map_err(|error| unavailable("storage pin", &error))?
            {
                return Err(unavailable(
                    "storage pin",
                    &"the pinned storage binding is not this deployment's",
                ));
            }
            transaction
                .execute(
                    "INSERT INTO documents_staged_objects
                         (object_id, version_id, binding_digest, sha256, length, staged_at)
                     VALUES ($1, $2, $3, $4, $5, now())",
                    &[
                        &object_id,
                        &record.version_id,
                        &store.binding_digest(),
                        &sha256,
                        &length,
                    ],
                )
                .await
                .map_err(|error| unavailable("staged object insert", &error))?;
            transaction
                .commit()
                .await
                .map_err(|error| unavailable("staged object commit", &error))?;
        }
        let transaction = client
            .transaction()
            .await
            .map_err(|error| unavailable("object write transaction", &error))?;
        self.store
            .fence(&transaction)
            .await
            .map_err(|error| unavailable("upload package admission", &error))?;
        store
            .put(sha256, bytes)
            .await
            .map_err(|error| unavailable("object write", &error))?;
        transaction
            .commit()
            .await
            .map_err(|error| unavailable("object write completion", &error))?;
        Ok(object_id)
    }

    /// Finalize the version with its content. `Ok(false)` when a concurrent
    /// attempt finalized the same content first; that attempt's content is
    /// kept and this one's is not.
    async fn finalize(
        &self,
        record: &Record,
        digest: &str,
        stored: Stored,
    ) -> Result<bool, ServiceError> {
        let version_id = record.version_id;
        let mut client = self.client().await?;
        let transaction = client
            .transaction()
            .await
            .map_err(|error| unavailable("finalize transaction", &error))?;
        self.store
            .fence(&transaction)
            .await
            .map_err(|error| unavailable("finalize package admission", &error))?;
        let row = transaction
            .query_one(
                "SELECT upload_state, computed_digest,
                        upload_expires_at <= transaction_timestamp(), erasure_state <> 'none'
                   FROM documents_versions WHERE version_id = $1 FOR UPDATE",
                &[&version_id],
            )
            .await
            .map_err(|error| unavailable("finalize lock", &error))?;
        let read = |error: tokio_postgres::Error| unavailable("finalize decode", &error);
        let state: String = row.try_get(0).map_err(read)?;
        let computed: Option<String> = row.try_get(1).map_err(read)?;
        let lapsed: bool = row.try_get(2).map_err(read)?;
        let erasing: bool = row.try_get(3).map_err(read)?;
        match state.as_str() {
            "finalized" if computed.as_deref() == Some(digest) => return Ok(false),
            "finalized" => return Err(ProblemCode::UploadFinalized.into()),
            "expired" => return Err(ProblemCode::UploadExpired.into()),
            _ if lapsed || erasing => return Err(ProblemCode::UploadExpired.into()),
            _ => {}
        }
        if !pin_storage(&*transaction, &self.storage)
            .await
            .map_err(|error| unavailable("storage pin", &error))?
        {
            return Err(unavailable(
                "storage pin",
                &"the pinned storage binding is not this deployment's",
            ));
        }
        let object_id = match stored {
            Stored::Database(bytes) => {
                transaction
                    .execute(
                        "INSERT INTO documents_contents (version_id, content) VALUES ($1, $2)",
                        &[&version_id, &bytes],
                    )
                    .await
                    .map_err(|error| unavailable("content insert", &error))?;
                None
            }
            Stored::Object(object_id) => {
                let committed = transaction
                    .execute(
                        "UPDATE documents_staged_objects SET committed = true
                          WHERE object_id = $1 AND version_id = $2 AND NOT committed",
                        &[&object_id, &version_id],
                    )
                    .await
                    .map_err(|error| unavailable("staged object commit", &error))?;
                if committed != 1 {
                    return Err(unavailable(
                        "staged object commit",
                        &"the staged object row is missing",
                    ));
                }
                Some(object_id)
            }
        };
        let part = job_part(version_id, &self.settings.verifier_binding);
        transaction
            .execute(
                "UPDATE documents_versions
                    SET upload_state = 'finalized', computed_digest = $2,
                        finalized_at = transaction_timestamp(), storage_backend = $3,
                        object_id = $4, verification_binding_digest = $5,
                        current_verification_part = $6, revision = revision + 1
                  WHERE version_id = $1",
                &[
                    &version_id,
                    &digest,
                    &self.storage.backend(),
                    &object_id,
                    &self.settings.verifier_binding,
                    &part,
                ],
            )
            .await
            .map_err(|error| unavailable("version finalize", &error))?;
        let key = JobKey::new(version_id, part)
            .map_err(|error| unavailable("verification job key", &error))?;
        enqueue(&transaction, &self.jobs, &key, None)
            .await
            .map_err(|error| unavailable("verification job enqueue", &error))?;
        transaction
            .commit()
            .await
            .map_err(|error| unavailable("finalize commit", &error))?;
        self.verification_wake.notify_one();
        Ok(true)
    }

    /// Only a decision to disclose may carry membership evidence. Both
    /// entries must be accepted before a view or any content leaves the store.
    pub(crate) async fn audit_representative_read(
        &self,
        caller: &Caller,
        target: ReadTarget,
        result: Result<usize, ProblemCode>,
    ) -> Result<(), ServiceError> {
        let event = match target {
            ReadTarget::List => DOCUMENT_LIST_EVENT,
            ReadTarget::Read(_) => DOCUMENT_READ_EVENT,
            ReadTarget::Download(..) => CONTENT_DOWNLOAD_EVENT,
        };
        let mut request = json!({"event": event, "actor": self.actor_reference(caller)?});
        let id = |id: Option<Uuid>| id.map_or_else(|| UNPARSED.to_owned(), |id| id.to_string());
        if let ReadTarget::Read(document) | ReadTarget::Download(document, _) = target {
            request["documentId"] = json!(id(document));
        }
        if let ReadTarget::Download(_, version) = target {
            request["versionId"] = json!(id(version));
        }
        let (outcome, count) = match result {
            Err(ProblemCode::MandateUnavailable | ProblemCode::ServiceUnavailable) => {
                ("unavailable", 0)
            }
            Err(_) => ("refused", 0),
            Ok(count) => {
                let (scope, mandates) = self
                    .representative
                    .as_ref()
                    .ok_or(ProblemCode::ServiceUnavailable)?;
                let memberships = mandates
                    .iter()
                    .map(|mandate| self.audit.membership(&scope.register, mandate))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|error| unavailable("audit membership", &error))?;
                request["memberships"] = Value::Array(memberships);
                ("allowed", count)
            }
        };
        let mut response = json!({"event": event, "outcome": outcome});
        match target {
            ReadTarget::List => response["itemCount"] = json!(count),
            ReadTarget::Download(..) => response["byteCount"] = json!(count),
            ReadTarget::Read(_) => {}
        }
        self.begin(event, request)
            .await?
            .finish(response)
            .await
            .map_err(|error| unavailable("audit response", &error))
    }

    /// The document `caller` may see: as its custodian, as the caller that
    /// reserved it, as the holder of a grant that releases its version
    /// now, or as the party's representative. Every other caller is
    /// answered as if it did not exist.
    pub async fn read(
        &self,
        caller: &Caller,
        document_id: Uuid,
    ) -> Result<DocumentView, ServiceError> {
        let result = self.read_document(caller, document_id).await;
        if self.representative.is_some() {
            self.audit_representative_read(
                caller,
                ReadTarget::Read(Some(document_id)),
                result.as_ref().map(|_| 0).map_err(ServiceError::problem),
            )
            .await?;
        }
        result
    }

    async fn read_document(
        &self,
        caller: &Caller,
        document_id: Uuid,
    ) -> Result<DocumentView, ServiceError> {
        let client = self.client().await?;
        let record = Self::record_in(&**client, document_id)
            .await?
            .ok_or_else(|| ServiceError::concealed(FailedCheck::Visibility))?;
        let access = self.access_in(&**client, caller, &record).await?;
        if !access.sees() {
            return Err(ServiceError::concealed(FailedCheck::Visibility));
        }
        self.present(&record, access)
    }

    /// The documents `caller` holds in custody or reserved, or only those
    /// of the represented party when acting for one, oldest first.
    pub async fn list(
        &self,
        caller: &Caller,
        page: &PageRequest,
    ) -> Result<DocumentPage, ServiceError> {
        let result = self.list_documents(caller, page).await;
        if self.representative.is_some() {
            self.audit_representative_read(
                caller,
                ReadTarget::List,
                result
                    .as_ref()
                    .map(|page| page.items.len())
                    .map_err(ServiceError::problem),
            )
            .await?;
        }
        result
    }

    async fn list_documents(
        &self,
        caller: &Caller,
        page: &PageRequest,
    ) -> Result<DocumentPage, ServiceError> {
        if self.representative.is_none() && !caller.may_hold_documents() {
            return Ok(DocumentPage {
                items: Vec::new(),
                next_cursor: None,
            });
        }
        let fetch = page.fetch();
        let client = self.client().await?;
        // Select one scope before pagination, including the lookahead row.
        let kind = caller.kind.as_str();
        let sign_in_issuer = caller.other_sign_in_issuer();
        let (visibility, mut parameters): (&str, Vec<&(dyn ToSql + Sync)>) =
            match &self.representative {
                Some((scope, _)) => (
                    "document.party_register = $1 AND document.party = $2
                     AND document.policy_id = ANY($3)",
                    vec![&scope.register, &scope.party, &scope.policies],
                ),
                None => (
                    "((document.custodian_issuer = $1 AND document.custodian_subject = $2
                       AND document.custodian_kind = $3
                       AND document.custodian_sign_in_issuer IS NOT DISTINCT FROM $4)
                      OR (version.actor_issuer = $1 AND version.actor_subject = $2
                          AND version.actor_kind = $3
                          AND version.actor_sign_in_issuer IS NOT DISTINCT FROM $4))",
                    vec![&caller.issuer, &caller.subject, &kind, &sign_in_issuer],
                ),
            };
        let mut after = String::new();
        if let Some(cursor) = &page.cursor {
            parameters.extend([&cursor.at as &(dyn ToSql + Sync), &cursor.id]);
            let last = parameters.len();
            after = format!(
                "AND (document.created_at, document.document_id) > (${}, ${last})",
                last - 1
            );
        }
        parameters.push(&fetch);
        let rows = client
            .query(
                &format!(
                    "SELECT {RECORD_COLUMNS} FROM {RECORD_FROM}
                      WHERE {visibility} {after}
                      ORDER BY document.created_at, document.document_id
                      LIMIT ${}",
                    parameters.len()
                ),
                &parameters,
            )
            .await
            .map_err(|error| unavailable("document list", &error))?;
        let records = rows
            .iter()
            .map(Record::from_row)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| unavailable("document decode", &error))?;
        let next_cursor = next_cursor(&records, page.limit, Record::cursor);
        let mut items = Vec::new();
        for record in records.iter().take(page.limit as usize) {
            let access = self.access_in(&**client, caller, record).await?;
            if access.listed() {
                items.push(self.present(record, access)?);
            }
        }
        Ok(DocumentPage { items, next_cursor })
    }

    /// Release the exact content of one version to its custodian, to the
    /// representative of the party it was reserved for, or to
    /// the holder of an active grant on that exact version whose profile is
    /// one of the policy's recipient profiles. Only a `ready` version whose
    /// approval is bound to its digest, its media type, and the current
    /// verifier binding is released, and its bytes are checked against the
    /// digest and length before the first byte is handed back. Every
    /// decision is audited. A caller that sees the document without being
    /// released its content, the owning system that is not its custodian,
    /// is answered `profile.not-authorized`; every other caller that may not
    /// have the content is answered as if the version did not exist, and the
    /// audit record carries only that answer.
    pub async fn download(
        &self,
        caller: &Caller,
        document_id: Uuid,
        version_id: Uuid,
    ) -> Result<ReleasedContent, ServiceError> {
        let started = Instant::now();
        let audit = if self.representative.is_some() {
            None
        } else {
            let reference = self.actor_reference(caller)?;
            Some(
                self.begin(
                    CONTENT_DOWNLOAD_EVENT,
                    json!({
                        "event": CONTENT_DOWNLOAD_EVENT,
                        "actor": reference,
                        "documentId": document_id.to_string(),
                        "versionId": version_id.to_string(),
                    }),
                )
                .await?,
            )
        };
        let result = self.release(caller, document_id, version_id).await;
        let (record, result) = match result {
            Ok((bytes, permit, media_type)) => {
                let length = bytes.len() as u64;
                let deadline = self
                    .settings
                    .deadline
                    .for_length(length)
                    .saturating_sub(started.elapsed());
                // Journaled before the body streams: `released` means the
                // content was admitted for transfer, not that it arrived.
                (
                    json!({
                        "event": CONTENT_DOWNLOAD_EVENT,
                        "outcome": "released",
                        "byteCount": length,
                    }),
                    Ok((bytes, permit, media_type, deadline)),
                )
            }
            Err(Release::Refused(problem)) => (
                json!({
                    "event": CONTENT_DOWNLOAD_EVENT,
                    "outcome": "refused",
                    "code": problem.problem().code(),
                }),
                Err(problem),
            ),
            Err(Release::Integrity) => (
                json!({
                    "event": CONTENT_DOWNLOAD_EVENT,
                    "outcome": "storage-integrity",
                    "byteCount": 0,
                }),
                Err(ProblemCode::ServiceUnavailable.into()),
            ),
            Err(Release::Unavailable) => (
                json!({
                    "event": CONTENT_DOWNLOAD_EVENT,
                    "outcome": "storage-unavailable",
                    "byteCount": 0,
                }),
                Err(ProblemCode::ServiceUnavailable.into()),
            ),
        };
        if let Some(audit) = audit {
            audit
                .finish(record)
                .await
                .map_err(|error| unavailable("audit response", &error))?;
        } else {
            self.audit_representative_read(
                caller,
                ReadTarget::Download(Some(document_id), Some(version_id)),
                result
                    .as_ref()
                    .map(|(bytes, ..)| bytes.len())
                    .map_err(ServiceError::problem),
            )
            .await?;
        }
        let (bytes, permit, media_type, deadline) = result?;
        Ok(ReleasedContent {
            media_type,
            length: bytes.len() as u64,
            body: ReleaseBody::new(bytes, permit, deadline),
        })
    }

    async fn release(
        &self,
        caller: &Caller,
        document_id: Uuid,
        version_id: Uuid,
    ) -> Result<(Vec<u8>, crate::transfer::TransferPermit, String), Release> {
        let client = self.client().await?;
        let record = Self::record_in(&**client, document_id)
            .await?
            .filter(|record| record.version_id == version_id)
            .ok_or_else(|| ServiceError::concealed(FailedCheck::Visibility))?;
        let access = self.access_in(&**client, caller, &record).await?;
        let digest = self.releasable(&record, access)?;
        let Some(permit) = self.settings.budget.try_reserve(record.length) else {
            tracing::warn!("the transfer budget is spent; the download was refused");
            return Err(ProblemCode::ServiceUnavailable.into());
        };
        match self
            .storage
            .read_with_client(client, version_id, record.object_id, digest, record.length)
            .await
        {
            Ok(bytes) => Ok((bytes, permit, record.media_type.clone())),
            Err(error) => Err(self.read_failure(caller, &record, error).await),
        }
    }

    /// The digest `access` may be released of `record`, or the answer to a
    /// caller that may not have its content.
    fn releasable<'a>(&self, record: &'a Record, access: Access) -> Result<&'a str, ServiceError> {
        match record.releasable_digest(&self.settings.verifier_binding) {
            Some(digest) if access.standing.custodian || access.granted() => Ok(digest),
            None if access.standing.custodian => {
                Err(ProblemCode::DocumentVersionNotReleasable.into())
            }
            // The owning system sees the document but is never released it.
            _ if access.standing.sees() => {
                Err(ServiceError::not_authorized(FailedCheck::Ownership))
            }
            _ => Err(ServiceError::concealed(FailedCheck::Visibility)),
        }
    }

    /// Why reading the content of `record` failed. A digest or binding
    /// mismatch is an integrity failure. Content that is gone is answered
    /// as a download of removed content when the version is now under
    /// removal, and is an integrity failure when it is not. Every other
    /// failure is the storage being unavailable.
    async fn read_failure(&self, caller: &Caller, record: &Record, error: StorageError) -> Release {
        let version = record.version_id;
        match error {
            StorageError::Binding
            | StorageError::BindingMismatch
            | StorageError::Object(ObjectStoreError::Integrity) => integrity(version, &error),
            StorageError::Missing | StorageError::Object(ObjectStoreError::Missing) => {
                let Ok(client) = self.client().await else {
                    return Release::Unavailable;
                };
                match Self::record_in(&**client, record.document_id).await {
                    Ok(Some(current))
                        if current.version_id == version && current.status.is_erasing() =>
                    {
                        match self.access_in(&**client, caller, &current).await {
                            Ok(access) => match self.releasable(&current, access) {
                                Err(problem) => Release::Refused(problem),
                                Ok(_) => integrity(version, &error),
                            },
                            // The failed read is logged where it happened.
                            Err(_) => Release::Unavailable,
                        }
                    }
                    Ok(_) => integrity(version, &error),
                    Err(_) => Release::Unavailable,
                }
            }
            StorageError::Object(_) | StorageError::Query(_) | StorageError::Store(_) => {
                tracing::warn!(
                    version = %version,
                    error = %error,
                    "content storage is unavailable; nothing was released"
                );
                Release::Unavailable
            }
        }
    }
}

/// Log a content integrity failure and answer it.
fn integrity(version: Uuid, error: &StorageError) -> Release {
    tracing::error!(
        version = %version,
        error = %error,
        "stored content failed its integrity check; nothing was released"
    );
    Release::Integrity
}

/// Why a release did not happen.
enum Release {
    Refused(ServiceError),
    /// The stored content failed its integrity check.
    Integrity,
    /// The content storage could not be read.
    Unavailable,
}

impl From<ServiceError> for Release {
    fn from(error: ServiceError) -> Self {
        Self::Refused(error)
    }
}

impl From<ProblemCode> for Release {
    fn from(problem: ProblemCode) -> Self {
        Self::Refused(problem.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_representative_sees_only_the_bound_party_under_an_allowed_policy() {
        let party = Uuid::new_v4();
        let scope = Representative {
            register: "civil".to_owned(),
            party,
            policies: vec!["named-share".to_owned()],
        };
        let access = scope.access(Some("civil"), Some(party), "named-share");
        assert!(access.sees());
        assert!(!access.standing.may_grant);
        assert!(!access.standing.may_list_grants());
        assert!(!registry_documents_core::may_request_erasure(
            access.standing
        ));
        assert_eq!(
            access.actions(DocumentStatus::Ready),
            [DocumentAction::Download]
        );
        assert!(access.actions(DocumentStatus::Suspended).is_empty());
        assert!(access.actions(DocumentStatus::Erased).is_empty());
        for hidden in [
            scope.access(None, None, "named-share"),
            scope.access(Some("other"), Some(party), "named-share"),
            scope.access(Some("civil"), Some(Uuid::new_v4()), "named-share"),
            scope.access(Some("civil"), Some(party), "citizen-delivery"),
        ] {
            assert!(!hidden.sees());
            assert!(hidden.actions(DocumentStatus::Ready).is_empty());
        }
    }

    #[test]
    fn every_problem_is_sorted_into_a_refusal_or_a_plain_answer() {
        let refusals: Vec<ProblemCode> = ProblemCode::ALL
            .iter()
            .copied()
            .filter(|problem| RefusalCode::of(*problem).is_some())
            .collect();
        assert_eq!(
            refusals,
            [
                ProblemCode::ActingForUnsupported,
                ProblemCode::AuthenticationRefused,
                ProblemCode::CallContextInvalid,
                ProblemCode::CallContextRequired,
                ProblemCode::CustodyNotPermitted,
                ProblemCode::MandateRefused,
                ProblemCode::MandateUnavailable,
                ProblemCode::ProfileNotAuthorized,
                ProblemCode::ResourceNotFound,
            ]
        );
        for problem in ProblemCode::ALL {
            if let Some(code) = RefusalCode::of(*problem) {
                assert_eq!(code.problem(), *problem);
            }
        }
    }

    #[test]
    fn a_plain_problem_converts_and_a_bare_refusal_code_does_not_become_a_refusal() {
        for problem in ProblemCode::ALL {
            let error = ServiceError::from(*problem);
            match RefusalCode::of(*problem) {
                None => assert_eq!(
                    error,
                    ServiceError::Problem(PlainProblem::new(*problem).unwrap())
                ),
                Some(_) => assert_eq!(
                    error,
                    ServiceError::from(ProblemCode::ServiceUnavailable),
                    "{problem:?}"
                ),
            }
            assert_eq!(error.failed_check(), None);
        }
    }

    #[test]
    fn a_refusal_answers_its_code_and_names_its_check() {
        let cases = [
            (
                ServiceError::unauthenticated(FailedCheck::TokenClaims),
                ProblemCode::AuthenticationRefused,
                FailedCheck::TokenClaims,
            ),
            (
                ServiceError::not_authorized(FailedCheck::Ownership),
                ProblemCode::ProfileNotAuthorized,
                FailedCheck::Ownership,
            ),
            (
                ServiceError::custody(FailedCheck::Operation),
                ProblemCode::CustodyNotPermitted,
                FailedCheck::Operation,
            ),
            (
                ServiceError::concealed(FailedCheck::Visibility),
                ProblemCode::ResourceNotFound,
                FailedCheck::Visibility,
            ),
            (
                ServiceError::KeySourceUnavailable,
                ProblemCode::ServiceUnavailable,
                FailedCheck::KeySourceUnavailable,
            ),
        ];
        for (error, problem, check) in cases {
            assert_eq!(error.problem(), problem);
            assert_eq!(error.failed_check(), Some(check));
        }
    }

    #[test]
    fn a_custody_refusal_names_the_operation() {
        assert_eq!(
            custody_refusal(ProblemCode::CustodyNotPermitted),
            ServiceError::custody(FailedCheck::Operation)
        );
        assert_eq!(
            custody_refusal(ProblemCode::DocumentPolicyUnknown),
            ServiceError::from(ProblemCode::DocumentPolicyUnknown)
        );
    }

    #[test]
    fn the_upload_path_names_the_upload() {
        let id = Uuid::nil();
        assert_eq!(
            upload_path(id),
            "/v1/uploads/00000000-0000-0000-0000-000000000000/content"
        );
    }

    #[test]
    fn a_cursor_survives_its_own_encoding_and_nothing_else_decodes() {
        let cursor = Cursor {
            at: DateTime::from_timestamp_micros(1_790_000_000_123_456).unwrap(),
            id: Uuid::new_v4(),
        };
        assert_eq!(Cursor::decode(&cursor.encode()), Some(cursor));
        for refused in [
            "",
            "zz",
            "00",
            &hex::encode("12:not-a-uuid"),
            &"a".repeat(300),
        ] {
            assert_eq!(Cursor::decode(refused), None, "{refused}");
        }
    }

    #[test]
    fn a_page_size_is_one_to_the_hard_cap() {
        assert_eq!(PageRequest::parse(None, None).unwrap().limit, 50);
        assert_eq!(PageRequest::parse(None, Some("100")).unwrap().limit, 100);
        for refused in ["0", "101", "-1", "ten"] {
            assert_eq!(
                PageRequest::parse(None, Some(refused)).unwrap_err(),
                ProblemCode::RequestInvalid
            );
        }
        assert_eq!(
            PageRequest::parse(Some("not-a-cursor"), None).unwrap_err(),
            ProblemCode::RequestInvalid
        );
    }

    #[test]
    fn the_next_cursor_is_set_only_when_a_further_row_exists() {
        let rows = [1_i64, 2, 3];
        let at = |n: &i64| Cursor {
            at: DateTime::from_timestamp_micros(*n).unwrap(),
            id: Uuid::nil(),
        };
        assert_eq!(next_cursor(&rows, 3, at), None);
        assert_eq!(next_cursor(&rows, 2, at), Some(at(&2).encode()));
    }

    fn caller(subject: &str) -> Caller {
        Caller {
            issuer: "https://identity.example.test".to_owned(),
            subject: subject.to_owned(),
            kind: ActorKind::Service,
            client_id: "civil-registry-app".to_owned(),
            profile_id: LocalId::new("custodian-app").unwrap(),
            role: registry_documents_core::ActsAs::Custodian,
            institution: None,
            sign_in: None,
        }
    }

    #[test]
    fn an_idempotency_key_is_scoped_to_the_principal_and_the_operation() {
        let key = key_digest(&caller("app"), RESERVE_OPERATION, "k-1");
        assert_eq!(key, key_digest(&caller("app"), RESERVE_OPERATION, "k-1"));
        assert_ne!(key, key_digest(&caller("other"), RESERVE_OPERATION, "k-1"));
        let human = Caller {
            kind: ActorKind::Human,
            ..caller("app")
        };
        assert_ne!(key, key_digest(&human, RESERVE_OPERATION, "k-1"));
        assert_ne!(key, key_digest(&caller("app"), "document.grant", "k-1"));
        assert_ne!(key, key_digest(&caller("app"), RESERVE_OPERATION, "k-2"));
        let signed_in = |caller: Caller, issuer: &str| Caller {
            sign_in: Some(registry_documents_core::SignIn {
                issuer: issuer.to_owned(),
                subject: caller.subject.clone(),
                for_party: false,
            }),
            ..caller
        };
        let at = |issuer: &str| {
            let person = signed_in(human.clone(), issuer);
            key_digest(&person, RESERVE_OPERATION, "k-1")
        };
        assert_eq!(
            at(&human.issuer),
            key_digest(&human, RESERVE_OPERATION, "k-1")
        );
        assert_ne!(at("https://provider.example.test"), at(&human.issuer));
        assert_ne!(
            at("https://provider.example.test"),
            at("https://other-provider.example.test")
        );
        // The person a service works for is no part of the service's keys.
        let service = signed_in(caller("app"), "https://provider.example.test");
        assert_eq!(key, key_digest(&service, RESERVE_OPERATION, "k-1"));
        // The parts are separated, so moving a byte between them changes it.
        assert_ne!(
            key_digest(&caller("ap"), RESERVE_OPERATION, "pk-1"),
            key_digest(&caller("app"), RESERVE_OPERATION, "k-1")
        );
    }
}
