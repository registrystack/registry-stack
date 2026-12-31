// SPDX-License-Identifier: Apache-2.0

use chrono::{DateTime, Utc};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use registry_platform_dispatch::{
    idempotency_key, AttemptTimeoutBound, JobPolicy, RetrySchedule, UncertainOutcome,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, time::Duration};
use uuid::Uuid;

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum Error {
    #[error("flow.request.malformed")]
    Malformed,
    #[error("idempotency.key-invalid")]
    IdempotencyKeyInvalid,
    #[error("flow.request.invalid")]
    Invalid,
    #[error("flow.lookup.page-required")]
    PageRequired,
    #[error("flow.access.unauthenticated")]
    Unauthenticated,
    #[error("flow.access.denied")]
    Denied,
    #[error("flow.run.not-visible")]
    Missing,
    #[error("flow.request.conflict")]
    Conflict,
    /// Something has happened to the run since the caller read its status.
    #[error("flow.run.changed")]
    Changed,
    /// The run has reached an end of its flow, so a stop comes too late.
    #[error("flow.run.end-reached")]
    EndReached,
    #[error("call-context.invalid")]
    CallContextInvalid,
    #[error("flow.start.person-required")]
    PersonRequired,
    #[error("flow.start.person-not-allowed")]
    PersonNotAllowed,
    /// The flow names roles for its page, and the person holds none of them.
    #[error("flow.start.role-required")]
    RoleRequired,
    #[error("flow.start.person-acting-for")]
    PersonActingFor,
    #[error("flow.start.person-external")]
    PersonExternal,
    #[error("flow.start.context-used")]
    ContextUsed,
    /// The reasons that hold the steps, as this caller may see them.
    #[error("flow.reconcile.nothing-to-ask")]
    NothingToAsk(Vec<NotAsked>),
    #[error("flow.reconcile.nothing-to-send")]
    NothingToSend,
    #[error("flow.deployment.incompatible")]
    Incompatible,
    #[error("flow.deployment.history-unsupported")]
    HistoryUnsupported,
    #[error("flow.runtime.unavailable")]
    Unavailable,
    /// No credential for the owner, so nobody was asked.
    #[error("flow.token.unavailable")]
    NoToken,
}

pub type Result<T> = std::result::Result<T, Error>;

// Keep database, file and audit details out of both HTTP problems and
// durable activity results. An unconfirmed audit write blocks the action.
impl Error {
    /// Refusals that only a start gives, because of the call context.
    pub(crate) const START: [Self; 7] = [
        Self::CallContextInvalid,
        Self::PersonRequired,
        Self::PersonNotAllowed,
        Self::RoleRequired,
        Self::PersonActingFor,
        Self::PersonExternal,
        Self::ContextUsed,
    ];

    /// What a command says besides the code, where the code alone leaves an
    /// operator without a next step.
    pub fn remedy(&self) -> Option<&'static str> {
        (*self == Self::HistoryUnsupported).then_some(
            "The database holds runs of an earlier Flow version that this one cannot continue. Nothing was changed. Start the earlier version again and finish or cancel its open runs. Then start this version with a new database, and keep the old one for its records.",
        )
    }

    pub(crate) fn io_unavailable(_may_include_private_path: std::io::Error) -> Self {
        Self::Unavailable
    }

    pub(crate) fn audit_unavailable(
        _unconfirmed_write: registry_platform_audit::AuditUnavailable,
    ) -> Self {
        Self::Unavailable
    }

    pub(crate) fn invalid_canonical_input(
        _may_quote_input: registry_platform_canonical_json::JcsError,
    ) -> Self {
        Self::Invalid
    }
}

impl From<tokio_postgres::Error> for Error {
    fn from(may_quote_row: tokio_postgres::Error) -> Self {
        crate::db::note_disconnect(&may_quote_row);
        Error::Unavailable
    }
}

impl From<serde_json::Error> for Error {
    fn from(_may_quote_input: serde_json::Error) -> Self {
        Error::Invalid
    }
}

pub(crate) const MAX_JSON_BYTES: usize = 1_048_576;
/// The status of a run names every request that it made, beside its result, so
/// a reply can be larger than a request.
pub(crate) const MAX_REPLY_BYTES: usize = 4 * MAX_JSON_BYTES;
pub(crate) const MAX_LOOKUP_CURSOR: usize = 256;
pub(crate) const LOOKUP_REMEDY: &str =
    r#"Add "page": {} to the request to list runs. Open a run for its result."#;

pub fn decode(bytes: &[u8]) -> Result<Value> {
    decode_up_to(bytes, MAX_JSON_BYTES)
}

pub fn decode_reply(bytes: &[u8]) -> Result<Value> {
    decode_up_to(bytes, MAX_REPLY_BYTES)
}

fn decode_up_to(bytes: &[u8], maximum: usize) -> Result<Value> {
    if bytes.len() > maximum {
        return Err(Error::Malformed);
    }
    parse_json_strict(bytes).map_err(|_may_quote_request_json| Error::Malformed)
}

pub(crate) fn digest(value: &Value) -> Result<String> {
    let bytes = canonicalize_json(value).map_err(Error::invalid_canonical_input)?;
    Ok(idempotency_key(b"registry-flow-canonical-v1", &[&bytes]))
}

pub(crate) fn identity(domain: &[u8], fields: &[&str]) -> String {
    idempotency_key(
        domain,
        &fields.iter().map(|s| s.as_bytes()).collect::<Vec<_>>(),
    )
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Read,
    Review,
    Answer,
    Exclusive,
    Notification,
    Other,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Binding {
    pub destination: String,
    pub audience: String,
    pub role: String,
    pub kind: Kind,
    pub owner_expiry: bool,
    pub maximum_attempts: i16,
    pub retry_delay_seconds: i64,
    pub attempt_timeout_milliseconds: u64,
    pub recovery_seconds: i64,
    pub receipt_seconds: i64,
    /// Only true for a durable business key enforced by the owner at commit.
    pub business_uniqueness: bool,
}

impl Binding {
    pub(crate) fn policy(&self) -> Result<JobPolicy> {
        if self.destination.is_empty()
            || self.role.is_empty()
            || self.audience.is_empty()
            || !(1..=100).contains(&self.maximum_attempts)
            || !(1..=86400).contains(&self.retry_delay_seconds)
            || !(1..=31_536_000).contains(&self.recovery_seconds)
            || self.receipt_seconds < self.recovery_seconds
            || self.recovery_seconds * 1000
                < i64::from(self.maximum_attempts)
                    * i64::try_from(self.attempt_timeout_milliseconds)
                        .unwrap_or(i64::MAX)
                        .min(60_001)
                    + i64::from(self.maximum_attempts - 1) * self.retry_delay_seconds * 1000
            || (self.kind == Kind::Exclusive && !self.business_uniqueness)
        {
            return Err(Error::Invalid);
        }
        let policy = JobPolicy {
            attempt_timeout: Duration::from_millis(self.attempt_timeout_milliseconds),
            maximum_attempts: self.maximum_attempts,
            retry: RetrySchedule::Frozen {
                delays_ms: vec![1000 * self.retry_delay_seconds; self.maximum_attempts as usize],
            },
            on_uncertain: if self.business_uniqueness || self.kind == Kind::Read {
                UncertainOutcome::RetryThenHold
            } else {
                UncertainOutcome::Hold
            },
            expires_at: None,
        };
        let bound = AttemptTimeoutBound::new(Duration::from_millis(1), Duration::from_secs(60))
            .map_err(|_invalid_timeout_bounds| Error::Invalid)?;
        if !policy.is_valid(&bound) {
            return Err(Error::Invalid);
        }
        Ok(policy)
    }
}

/// Installed and independently verified project, containing no credentials.
#[derive(Clone, PartialEq)]
pub struct Package {
    pub institution: String,
    pub project: String,
    pub version: String,
    pub package_digest: String,
    pub bytes: Vec<u8>,
    pub bindings: BTreeMap<String, Binding>,
}

impl Package {
    pub fn binding_revision(&self) -> Result<String> {
        let verified =
            registry_platform_dispatch::idempotency_key(b"flow-deployment-v1", &[&self.bytes]);
        digest(&serde_json::json!([verified, self.bindings]))
    }
}

/// Producer-supplied reference, only after it has been resolved under current access.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Reference {
    pub source: String,
    pub object_type: String,
    pub reference: String,
}

// Distinguish an omitted member from a supplied null.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

// Keep pagination out of Reference and its digest. Only an object selects
// the page route, and only omission selects a complete result read.
pub(crate) fn lookup_request(mut input: Value) -> Result<(Reference, Option<LookupOptions>)> {
    let fields = input.as_object_mut().ok_or(Error::Invalid)?;
    let page = match fields.remove("page") {
        None => None,
        Some(object @ Value::Object(_)) => Some(serde_json::from_value(object)?),
        Some(_) => return Err(Error::Invalid),
    };
    Ok((serde_json::from_value(input)?, page))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LookupOptions {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub cursor: Option<String>,
}

/// One live page in admission order. Open an item's status link to read a result.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LookupPage {
    pub items: Vec<Status>,
    /// Continue with the same caller, visibility and reference.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<String>,
}

pub struct Call {
    pub step: String,
    pub operation: String,
    pub call: Value,
    pub protected: Value,
    pub deadline_seconds: Option<i64>,
}

pub enum Advance {
    Call(Call),
    End { outcome: String, output: Value },
}

/// The checked core is the only implementation of routing and type checking.
/// Arguments are the exact stored projection and immutable owner results.
pub trait Plan: Send + Sync {
    fn package(&self) -> &Package;
    /// Pin admissions to the interpreter selected by this checked definition.
    fn interpreter_version(&self) -> &'static str {
        crate::INTERPRETER_VERSION
    }
    /// Only a verified v2 installation may supply a scoped execution.
    fn execution(&self) -> Option<&registry_flow_core::Plan> {
        None
    }
    /// Other occurrences of the same exclusive action on the immediate
    /// unconditional route whose keys are already fixed by admission.
    fn subsequent_business_keys(
        &self,
        _trigger: &str,
        _step: &str,
        _input: &Value,
    ) -> Result<Vec<(String, String)>> {
        Ok(Vec::new())
    }
    /// Only a checked document storage call may complete a prior reservation.
    fn stores_document(&self, _trigger: &str, _step: &str) -> bool {
        false
    }
    /// A step of this flow needs the person who applied, so its start must
    /// prove one.
    fn needs_person(&self, _trigger: &str) -> bool {
        false
    }
    /// Only legacy plans interpret the document request fields as protected start evidence.
    fn uses_legacy_document_start(&self) -> bool {
        true
    }
    fn authorize(&self, trigger: &str, role: &str) -> Result<()>;
    fn validate_admission(&self, trigger: &str, role: &str, input: &Value) -> Result<()>;
    /// The people who may start this flow from a page, if it has one.
    fn page(&self, _trigger: &str) -> Option<&registry_flow_core::Page> {
        None
    }
    /// The input alone, for a caller that was admitted by `page`.
    fn validate_input(&self, _trigger: &str, _input: &Value) -> Result<()> {
        Err(Error::Incompatible)
    }
    /// The declared field that `validate_admission` refuses, as a pointer of
    /// field names without values. Empty when no declared field is at fault.
    fn refused_input_field(&self, _trigger: &str, _input: &Value) -> Option<String> {
        None
    }
    fn advance(
        &self,
        trigger: &str,
        input: &Value,
        replies: &BTreeMap<String, Value>,
    ) -> Result<Advance>;
}

#[derive(Clone)]
pub struct Principal {
    pub subject: String,
    pub role: String,
    pub permissions: Vec<Permission>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Permission {
    Start,
    ReadOwn,
    ReadResult,
    ReadAll,
    Withdraw,
    Reconcile,
    Cancel,
    Wake,
}

impl Principal {
    pub(crate) fn require(&self, permission: Permission) -> Result<()> {
        if self.subject.is_empty()
            || self.role.is_empty()
            || !self.permissions.contains(&permission)
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Admission {
    pub run: Uuid,
    pub version: String,
    pub receipt: Uuid,
    pub status_link: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub status_link: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    /// External work for a v2 run. Only single-run inspection with read-all
    /// includes this projection. An occurrence never grants result access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrences: Option<OccurrenceSummary>,
    pub waiting_for: Option<String>,
    pub last_confirmed_at: Option<DateTime<Utc>>,
    pub run: Uuid,
    pub revision: i64,
    pub version: String,
    pub state: String,
    pub reason: Option<String>,
    /// The accepted command that is stopping the run: `cancel` or `withdraw`.
    /// The run ends when its owners have accounted for every request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopping: Option<String>,
    pub outcome: Option<String>,
    pub last_confirmed_step: Option<String>,
    pub admitted_at: DateTime<Utc>,
    pub checked_at: Option<DateTime<Utc>>,
    pub check_expected_at: Option<DateTime<Utc>>,
    pub due_at: Option<DateTime<Utc>>,
    pub receipt: Option<Uuid>,
    pub next_action: Option<String>,
    /// When the named action is accepted, if it has to wait for the end of a
    /// recovery window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_from: Option<DateTime<Utc>>,
    /// Only in the answer to a command for a v1alpha2 run: requests that have
    /// left and may have arrived, also after the caller read the status. A
    /// `cancel` or `withdraw` asks each owner to close them. A repeated command
    /// returns the count from when it was accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub may_have_arrived: Option<OpenRequests>,
    /// Only in the answer to a `cancel` or `withdraw` with `evenIfChanged` that
    /// would have been refused without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_since: Option<ChangedSince>,
    /// Only in the answer to a `reconcile` of a v1alpha2 run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciled: Option<Reconciled>,
}

/// What a `reconcile` does for the open steps of a run.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Reconciled {
    /// Requests whose owner is asked, or whose next try is already planned.
    pub asked: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_asked: Vec<NotAsked>,
    /// What the person may have to do after this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Held steps for which a `reconcile` does nothing.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NotAsked {
    /// Why they are held, in the word of the status.
    pub reason: String,
    /// Only for a caller with read-all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
}

/// One case, as its own person sees it on a page.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OwnRun {
    pub run: Uuid,
    /// The flow that the person started, by its name in the path of the start.
    pub flow: String,
    pub version: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopping: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// The result of the case. A list leaves it out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    pub admitted_at: DateTime<Utc>,
    pub status_link: String,
}

impl OwnRun {
    pub(crate) fn new(flow: String, status: Status) -> Self {
        Self {
            run: status.run,
            flow,
            version: status.version,
            state: status.state,
            stopping: status.stopping,
            outcome: status.outcome,
            output: status.output,
            admitted_at: status.admitted_at,
            status_link: status.status_link,
        }
    }
}

/// The cases of one person, newest first.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OwnRuns {
    pub items: Vec<OwnRun>,
    /// Present while there are older cases.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// What has happened to the run after the revision that the caller had read.
/// Without read-all it has only the state, which the status shows too.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ChangedSince {
    /// Requests that got their last answer, or that Flow or a person ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled: Option<u32>,
    /// The steps of these requests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
    /// The kinds of the commands that were accepted in the meantime.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    /// The state of the run when the command came.
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Requests that no owner has answered for good.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OpenRequests {
    pub requests: u32,
    /// The steps that sent them. Only for a caller with read-all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OccurrenceSummary {
    /// Each reservation counts once, including retries of the same request.
    pub by_state: BTreeMap<OccurrenceState, u32>,
    /// Counts only operations that have reached a disposition.
    pub by_disposition: BTreeMap<OccurrenceDisposition, u32>,
    /// Opaque correlation within this run. Keys cannot be used for owner calls.
    pub details: BTreeMap<String, OccurrenceStatus>,
    /// Each connection of the project that gives no answer now, and since when.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unanswered: BTreeMap<String, DateTime<Utc>>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OccurrenceStatus {
    /// Local checked step ID when the original definition and request remain available.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::LocalId>")
    )]
    pub step: Option<String>,
    /// Active merge rounds, outermost first, for example "round 2 of 3".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round: Option<String>,
    pub state: OccurrenceState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disposition: Option<OccurrenceDisposition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<OccurrenceAction>,
    /// The document that this step stored. A cancel or the end of the run does
    /// not remove it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<String>,
    /// The access to a document that this step gave. A cancel or the end of
    /// the run does not take it back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<GivenAccess>,
    /// End of the current recovery window, or of the run for a request that has
    /// not left. Only the owner can prove expiry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cutoff: Option<DateTime<Utc>>,
    /// What one more order does with a held request that it can send again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_again: Option<SendAgain>,
    /// When the named action is accepted, if it has to wait for the end of a
    /// recovery window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_from: Option<DateTime<Utc>>,
    /// Only while the receiver of a message asked Flow to wait for its limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<LimitStatus>,
}

/// The message waits for a limit of Notifications and goes by itself.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LimitStatus {
    pub name: Limit,
    /// The next try. The time of the run ends the wait if it comes first.
    pub until: DateTime<Utc>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Limit {
    /// The messages of one day to this address.
    #[serde(rename = "recipient-limit")]
    Recipient,
    /// The messages of one day from this sender.
    #[serde(rename = "daily-limit")]
    Daily,
    /// The requests in a short time from this sender.
    #[serde(rename = "rate-limit")]
    Rate,
}

/// A request that a person can have sent again under its first key.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SendAgain {
    pub risk: SendRisk,
    /// The connection of the project that receives the request.
    pub connection: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_sent_at: Option<DateTime<Utc>>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SendRisk {
    /// Every request was refused or never left. `reconcile` sends it again.
    None,
    /// The owner does not know the key. If it was restored from a backup, the
    /// first request can still have had its effect. Needs `sendAgain`.
    MayHaveArrived,
    /// As before, and the owner may have forgotten the key or may not say that
    /// it knows it. Needs `sendAgain`.
    KeyMayBeForgotten,
}

/// The ids of Document Store. They name no person.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GivenAccess {
    pub document: String,
    pub grant: String,
    pub expiry: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OccurrenceState {
    Unsent,
    Reserved,
    Unknown,
    Retryable,
    Accepted,
    Confirmed,
    Closed,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OccurrenceDisposition {
    Suppressed,
    Abandoned,
    Prevented,
    Closed,
    Committed,
    NotChecked,
    Unverified,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OccurrenceAction {
    AwaitDispatch,
    AwaitOffice,
    AwaitOwner,
    AwaitLookup,
    AwaitClosure,
    AwaitStop,
    AwaitOperator,
    AwaitRestore,
    Reconcile,
    /// Asking the owner cannot help. A cancel ends the step.
    Cancel,
    /// Only a person can end the step, with an unknown outcome.
    CloseUnverified,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Withdraw,
    Reconcile,
    Cancel,
    CloseUnverified,
}

/// An officer's report is never a receipt from the receiving system.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OfficerReport {
    pub occurrence: registry_platform_yaml::ExternalId,
    pub evidence_digest: registry_platform_yaml::Digest,
    pub reported_disposition: ReportedDisposition,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportedDisposition {
    Unknown,
    Committed,
    NotCommitted,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Command {
    pub command_id: Uuid,
    pub action: Action,
    /// The revision of the status that the caller has read. A later one that
    /// only a check has added does not refuse the command.
    pub expected_revision: i64,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<OfficerReport>,
    /// Only with `reconcile`, after its status offered it: send a request
    /// again that may already have arrived. The owner is asked first.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub send_again: bool,
    /// Only with `cancel` or `withdraw`: stop also if something has happened to
    /// the run since the expected revision. The answer says in `changedSince` what.
    /// Without it such a stop is refused with `flow.run.changed`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub even_if_changed: bool,
}
