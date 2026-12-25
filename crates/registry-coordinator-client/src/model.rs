// SPDX-License-Identifier: Apache-2.0
use chrono::{DateTime, Utc};
use registry_platform_audit::operator_reason::{reason_code, OperatorReason, ReasonCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    str::FromStr,
};
use uuid::Uuid;

/// Why a Coordinator operator took a recovery action.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoordinatorReasonCode {
    /// The receiving product or provider answers again after an outage.
    ReceiverRecovered,
    /// A call's answer was lost, so its effect is unknown.
    ResponseLost,
    /// The effect was checked or settled in the provider's own records.
    SettledOutOfBand,
    /// The request behind the run was withdrawn or is no longer needed.
    RequestWithdrawn,
    /// A corrected run or workflow revision replaces this run.
    Superseded,
    /// A restore or point-in-time recovery of the Coordinator database.
    DatabaseRestore,
    /// Investigation of a suspected fault, duplicated effect or compromise.
    Incident,
    /// Anything else; requires an operator reference.
    Other,
}

impl CoordinatorReasonCode {
    /// The complete closed vocabulary, in documented order.
    pub const ALL: &'static [Self] = &[
        Self::ReceiverRecovered,
        Self::ResponseLost,
        Self::SettledOutOfBand,
        Self::RequestWithdrawn,
        Self::Superseded,
        Self::DatabaseRestore,
        Self::Incident,
        Self::Other,
    ];

    /// The exact wire and journal spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReceiverRecovered => reason_code::RECEIVER_RECOVERED,
            Self::ResponseLost => "response-lost",
            Self::SettledOutOfBand => "settled-out-of-band",
            Self::RequestWithdrawn => "request-withdrawn",
            Self::Superseded => "superseded",
            Self::DatabaseRestore => "database-restore",
            Self::Incident => reason_code::INCIDENT,
            Self::Other => reason_code::OTHER,
        }
    }
}

impl ReasonCode for CoordinatorReasonCode {
    fn as_str(&self) -> &'static str {
        Self::as_str(*self)
    }

    fn requires_reference(&self) -> bool {
        matches!(self, Self::Other)
    }
}

impl fmt::Display for CoordinatorReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CoordinatorReasonCode {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|code| code.as_str() == text)
            .ok_or(())
    }
}

/// The reason an operator gives for a Coordinator recovery action.
pub type CoordinatorReason = OperatorReason<CoordinatorReasonCode>;

// Response documents ignore members this client does not recognise, so a
// minor release can add them. The request body the client sends stays closed.

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartRunRequest {
    pub workflow: String,
    #[serde(deserialize_with = "revision")]
    pub workflow_revision: String,
    pub input: Value,
}

/// The active compiled contract visible to a caller allowed to start it.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct WorkflowContract {
    pub workflow: String,
    #[serde(deserialize_with = "revision")]
    pub workflow_revision: String,
    pub input: Value,
    pub outcomes: BTreeMap<String, Value>,
}

/// The reference of a case, for the operators of its workflow only.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaseReference {
    /// The name that the owner of the procedure gave the field.
    pub label: String,
    /// `None` when the start had no value there, or one of another form.
    pub value: Option<String>,
}

/// The reference that a run list is searched for. Its debug form leaves the
/// value out, because a reference can lead to a person.
#[derive(Clone, PartialEq, Eq)]
pub struct SearchedReference(String);

impl SearchedReference {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl<T: Into<String>> From<T> for SearchedReference {
    fn from(value: T) -> Self {
        Self(value.into())
    }
}

impl std::fmt::Debug for SearchedReference {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SearchedReference(..)")
    }
}

/// The authenticated runtime's progress, not authorization to source records.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", try_from = "RunStatusDocument")]
pub struct RunStatus {
    pub run_id: Uuid,
    pub workflow: String,
    /// The authored title of the workflow this run was admitted on. It is
    /// absent when the workflow has no title and after erasure.
    pub workflow_label: Option<String>,
    /// The reference that the operators of this workflow know the case by. It
    /// is `None` for a requester, for a workflow whose owner named no field for
    /// it, and after erasure.
    pub case_reference: Option<CaseReference>,
    pub workflow_revision: String,

    pub binding_digest: String,
    pub step: String,
    /// The authored label of `step` in the workflow definition the run was
    /// admitted on; `None` when the step has none.
    pub step_label: Option<String>,
    pub state: String,
    pub outcome: Option<String>,
    pub output: Option<Value>,
    pub failure_code: Option<String>,
    /// Where a refused call input left its operation contract, as an RFC 6901
    /// pointer that names no value.
    pub failure_path: Option<String>,
    pub admitted_at: DateTime<Utc>,
    pub deadline_at: DateTime<Utc>,
    pub next_due_at: Option<DateTime<Utc>>,
    pub uncertain: bool,
    pub restore_review_required: bool,
    pub cancel_requested: bool,
    pub authored_cancel_requested: bool,
    /// The office that must act on this run now, for operators only. A named
    /// office does not settle an uncertain call or make it safe to repeat.
    pub office: Option<String>,
    /// The name of `office`, for operators only. A package built before v0.62.0
    /// has none, so show the identifier then.
    pub office_label: Option<String>,
    /// Why the newer revision that a correction last read answers nothing:
    /// `revision-unrecognized` or `revision-before-request`. The run keeps
    /// waiting, and the code remains after the correction is overdue.
    pub revision_finding: Option<String>,
    /// Who closed this run's follow-up work, for operators only. It is absent
    /// while the work is open, when there is none, and after erasure.
    pub follow_up_resolved_by: Option<ResolvedBy>,
    /// When this run's follow-up work was handed to its office, for operators
    /// only.
    pub follow_up_recorded_at: Option<DateTime<Utc>>,
    /// When the run entered the stop that `state` shows. A run that stops again
    /// after a retry has the time of the last stop. It is absent while the run
    /// goes on.
    pub stopped_at: Option<DateTime<Utc>>,
}

// Admissions add a positive authored duration; retained status keeps that deadline.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunStatusDocument {
    #[serde(deserialize_with = "run_id")]
    run_id: Uuid,
    workflow: String,
    #[serde(default)]
    workflow_label: Option<String>,
    #[serde(default)]
    case_reference: Option<CaseReference>,
    #[serde(deserialize_with = "revision")]
    workflow_revision: String,

    binding_digest: String,
    step: String,
    #[serde(default)]
    step_label: Option<String>,
    #[serde(deserialize_with = "run_state")]
    state: String,
    outcome: Option<String>,
    output: Option<Value>,
    failure_code: Option<String>,
    #[serde(default, deserialize_with = "failure_path")]
    failure_path: Option<String>,
    admitted_at: DateTime<Utc>,
    deadline_at: DateTime<Utc>,
    next_due_at: Option<DateTime<Utc>>,
    uncertain: bool,
    restore_review_required: bool,
    cancel_requested: bool,
    authored_cancel_requested: bool,
    #[serde(default)]
    office: Option<String>,
    #[serde(default)]
    office_label: Option<String>,
    #[serde(default)]
    revision_finding: Option<String>,
    #[serde(default)]
    follow_up_resolved_by: Option<ResolvedBy>,
    #[serde(default)]
    follow_up_recorded_at: Option<DateTime<Utc>>,
    #[serde(default)]
    stopped_at: Option<DateTime<Utc>>,
}

impl TryFrom<RunStatusDocument> for RunStatus {
    type Error = &'static str;

    fn try_from(document: RunStatusDocument) -> Result<Self, Self::Error> {
        if document.deadline_at <= document.admitted_at {
            return Err("expected a deadline after admission");
        }
        // A leased Finish may commit while restore review projects attention.
        // Retention can erase output without erasing the completed outcome.
        let finished = document.state == "finished";
        let restore_review = document.state == "attention" && document.restore_review_required;
        if document.outcome.is_some() && !(finished || restore_review)
            || document.outcome.is_none() && (finished || document.output.is_some())
        {
            return Err("expected terminal evidence consistent with the run state");
        }
        Ok(Self {
            run_id: document.run_id,
            workflow: document.workflow,
            workflow_label: document.workflow_label,
            case_reference: document.case_reference,
            workflow_revision: document.workflow_revision,
            binding_digest: document.binding_digest,
            step: document.step,
            step_label: document.step_label,
            state: document.state,
            outcome: document.outcome,
            output: document.output,
            failure_code: document.failure_code,
            failure_path: document.failure_path,
            admitted_at: document.admitted_at,
            deadline_at: document.deadline_at,
            next_due_at: document.next_due_at,
            uncertain: document.uncertain,
            restore_review_required: document.restore_review_required,
            cancel_requested: document.cancel_requested,
            authored_cancel_requested: document.authored_cancel_requested,
            office: document.office,
            office_label: document.office_label,
            revision_finding: document.revision_finding,
            follow_up_resolved_by: document.follow_up_resolved_by,
            follow_up_recorded_at: document.follow_up_recorded_at,
            stopped_at: document.stopped_at,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StepStatus {
    pub step: String,
    pub state: String,
    pub generation: i64,
    pub attempt: i16,
    pub next_due_at: Option<DateTime<Utc>>,
    pub lease_expires_at: Option<DateTime<Utc>>,
    pub command_prepared: bool,
    pub uncertain: bool,
    pub receipt_expired: bool,
    pub failure_code: Option<String>,
    /// Where a refused call input left its operation contract, as an RFC 6901
    /// pointer that names no value.
    #[serde(default, deserialize_with = "failure_path")]
    pub failure_path: Option<String>,
    /// What a person needs to clear a hold: for `in-force-ambiguous`, the
    /// two records in force and the date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_detail: Option<HoldDetail>,
    /// The configured name of the connection this step calls. For a wait it is
    /// the connection of the step it observes. It is absent for a step that
    /// calls nothing, when the run's definition cannot be read, and from an
    /// older Coordinator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
}

/// The records and date behind a held step.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HoldDetail {
    pub date: String,
    pub record_ids: Vec<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RetryBlockReason {
    NotRecoverable,
    DeadlineReached,
    ReceiptExpired,
    BindingChanged,
    OtherBindingLive,
    SnapshotIncompatible,
    Cancelled,
    RestoreHold,
    RestoreReviewRequired,
    PayloadErased,
    EvaluationUncertain,
    MutationUncertain,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EffectKind {
    Read,
    Mutation,
    Evaluation,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum KeyRequirement {
    None,
    Required,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RecoverySemantics {
    ReadAgain,
    SameCommandAndReceipt,
    SameCommand,
    HoldAfterDispatch,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OperationIdentity {
    pub id: String,
    #[serde(deserialize_with = "operation_version")]
    pub version: u32,
    pub product: String,
    pub effect: EffectKind,
    pub key_requirement: KeyRequirement,
    pub requires_preparation: bool,
    pub recovery: RecoverySemantics,
    pub read_receipt: bool,
}

/// The run's recovery instruction takes precedence over the operation defaults.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RecoveryAction {
    /// Check the original receipt without sending the command again.
    Reconcile,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", try_from = "RecoveryStatusDocument")]
pub struct RecoveryStatus {
    pub retry_allowed: bool,
    /// Whether this caller currently has recovery authority. Absent when an
    /// older Coordinator does not report caller-specific authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_authorized: Option<bool>,
    pub reason: Option<RetryBlockReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<OperationIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<RecoveryAction>,
    /// The connection of the current step, as on its `StepStatus`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    /// Until when the same command can go again without a second effect, by
    /// what the operator declared about the service.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repeatable_until: Option<DateTime<Utc>>,
}
// Validate the runtime's one recovery decision before exposing it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryStatusDocument {
    retry_allowed: bool,
    #[serde(default, deserialize_with = "optional_boolean")]
    retry_authorized: Option<bool>,
    reason: Option<RetryBlockReason>,
    operation: Option<OperationIdentity>,
    #[serde(default, deserialize_with = "present")]
    next_action: Option<RecoveryAction>,
    #[serde(default)]
    connection: Option<String>,
    #[serde(default)]
    repeatable_until: Option<DateTime<Utc>>,
}

impl TryFrom<RecoveryStatusDocument> for RecoveryStatus {
    type Error = &'static str;

    fn try_from(document: RecoveryStatusDocument) -> Result<Self, Self::Error> {
        if document.retry_allowed != document.reason.is_none()
            || (document.retry_allowed && document.next_action.is_some())
        {
            return Err("expected a consistent recovery decision");
        }
        Ok(Self {
            retry_allowed: document.retry_allowed,
            retry_authorized: document.retry_authorized,
            reason: document.reason,
            operation: document.operation,
            next_action: document.next_action,
            connection: document.connection,
            repeatable_until: document.repeatable_until,
        })
    }
}

// Only omission represents a legacy Coordinator. JSON null is not an
// authority decision and must not silently become absence.
fn optional_boolean<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EffectState {
    Accepted,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EffectStatus {
    pub step: String,
    pub operation: OperationIdentity,
    #[serde(deserialize_with = "revision")]
    pub operation_revision: String,
    /// The configured name of the connection this step calls. It is absent from
    /// an older Coordinator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    pub state: EffectState,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", try_from = "WaitStatusDocument")]
pub struct WaitStatus {
    pub step: String,
    pub accepted_step: String,
    pub completion: String,
    #[serde(deserialize_with = "revision")]
    pub completion_revision: String,
    pub timeout_at: DateTime<Utc>,
    pub next_observation_at: Option<DateTime<Utc>>,
    pub not_before: DateTime<Utc>,
    pub minimum_interval_seconds: u32,
    pub observations: u32,
    pub observation_limit: u32,
    /// What the latest answered read of a followed BReg Proposal showed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_observation: Option<LastObservation>,
    /// The operator's "Open the request" link for an eligible BReg Proposal
    /// or Casework review wait, when its connection configures one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_link: Option<String>,
}

/// The latest answered read of a followed BReg Proposal. It carries no
/// Proposal input and names no person. `state_since` is when Coordinator
/// first saw the current state and turn, not when BReg entered it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LastObservation {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<String>,
    pub submission_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_refusal: Option<String>,
    pub observed_at: DateTime<Utc>,
    pub state_since: DateTime<Utc>,
}

// The runtime owns the polling fence; inspection must preserve its valid budget.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WaitStatusDocument {
    step: String,
    accepted_step: String,
    completion: String,
    #[serde(deserialize_with = "revision")]
    completion_revision: String,
    timeout_at: DateTime<Utc>,
    next_observation_at: Option<DateTime<Utc>>,
    not_before: DateTime<Utc>,
    minimum_interval_seconds: u32,
    observations: u32,
    observation_limit: u32,
    #[serde(default)]
    last_observation: Option<LastObservation>,
    #[serde(default)]
    request_link: Option<String>,
}

impl TryFrom<WaitStatusDocument> for WaitStatus {
    type Error = &'static str;

    fn try_from(document: WaitStatusDocument) -> Result<Self, Self::Error> {
        if !(30..=86_400).contains(&document.minimum_interval_seconds)
            || document.observation_limit == 0
            || document.observations > document.observation_limit
        {
            return Err("expected a consistent observation budget");
        }
        Ok(Self {
            step: document.step,
            accepted_step: document.accepted_step,
            completion: document.completion,
            completion_revision: document.completion_revision,
            timeout_at: document.timeout_at,
            next_observation_at: document.next_observation_at,
            not_before: document.not_before,
            minimum_interval_seconds: document.minimum_interval_seconds,
            observations: document.observations,
            observation_limit: document.observation_limit,
            last_observation: document.last_observation,
            request_link: document.request_link,
        })
    }
}

/// A Messaging receipt describes acceptance of the submission, never delivery.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ReminderState {
    Accepted,
    /// It was not sent and nothing sends it any more.
    Rejected,
    /// A notice of a correction that was not sent yet. It goes out at a later
    /// check of the correction.
    Retry,
    /// Nobody knows whether the message arrived. With `resolved_by`, a person
    /// closed it, because Messaging holds no receipt.
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReminderStatus {
    /// The wait that the message belongs to: the reminder of a review or the
    /// notice of a correction.
    pub step: String,
    pub visit: u16,
    pub state: ReminderState,
    pub recorded_at: DateTime<Utc>,
    /// Set when a person closed a message without a receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<ResolvedBy>,
}

/// Which evidence the office needs to resolve a handover.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WorkResolution {
    SourceConfirmationRequired,
    RecordedReference,
}

/// Who closed a handover.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ResolvedBy {
    /// The owning service confirmed the outcome.
    Service,
    /// An authorized operator recorded a reference. No service confirmed it.
    Person,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FollowUpStatus {
    pub office: String,
    pub work: String,
    pub resolution: WorkResolution,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_link: Option<String>,
    /// Linked run for a late decision. The original run stays closed.
    #[serde(
        default,
        deserialize_with = "continuation_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub continuation: Option<Uuid>,
    /// The office must record the late outcome and notice when this is true.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub notice_required: Option<bool>,
    /// The review request may still be open, because its withdrawal was never
    /// confirmed. Absent once the work is closed.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub request_may_be_open: Option<bool>,
    pub recorded_at: DateTime<Utc>,
    // The service explicitly returns null while the handover remains open.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub resolved_at: Option<DateTime<Utc>>,
    /// Who closed the work, once it is closed.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub resolved_by: Option<ResolvedBy>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", try_from = "RunInspectionDocument")]
pub struct RunInspection {
    pub run: RunStatus,
    pub steps: Vec<StepStatus>,
    pub effects: Vec<EffectStatus>,
    pub waits: Vec<WaitStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow_up: Option<FollowUpStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reminders: Vec<ReminderStatus>,
    pub recovery: RecoveryStatus,
    /// What the lookup of the original receipt found. Only the answer of
    /// `reconcile` has it, and an older Coordinator never sends it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_check: Option<ReceiptCheck>,
}

/// What a lookup of an original receipt found.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ReceiptCheckResult {
    /// The original receipt matched and the step is settled.
    Confirmed,
    /// The service cannot match a receipt, or it expired. This does not show
    /// that the request never arrived.
    NotConfirmed,
    /// The payment service has this request and does not know how it ended.
    /// Money may have moved.
    StillUnknown,
    /// The lookup gave no usable answer, which says nothing about the request.
    Unavailable,
}

/// The answer of one receipt check. It never permits anything: offer a retry
/// only when `retry_allowed` and `retry_authorized` of the recovery status are
/// true.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptCheck {
    pub result: ReceiptCheckResult,
    /// True only with `Unavailable`, when a later lookup meets the same cause
    /// and an administrator has to look at the connection or the service.
    pub lasting: bool,
}

// The runtime reads one step row per run step and builds each effect and wait
// from those rows in the same transaction, so evidence names this run's steps.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunInspectionDocument {
    run: RunStatus,
    steps: Vec<StepStatus>,
    effects: Vec<EffectStatus>,
    waits: Vec<WaitStatus>,
    #[serde(default)]
    reminders: Vec<ReminderStatus>,
    #[serde(default, deserialize_with = "present")]
    follow_up: Option<FollowUpStatus>,
    recovery: RecoveryStatus,
    #[serde(default, deserialize_with = "present")]
    receipt_check: Option<ReceiptCheck>,
}

// An optional property may be absent. If present, its value cannot be null.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn continuation_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Uuid>, D::Error> {
    run_id(deserializer).map(Some)
}

impl TryFrom<RunInspectionDocument> for RunInspection {
    type Error = &'static str;

    fn try_from(document: RunInspectionDocument) -> Result<Self, Self::Error> {
        let mut steps = BTreeMap::new();
        for step in &document.steps {
            if steps.insert(step.step.as_str(), step).is_some() {
                return Err("expected one entry per run step");
            }
        }
        if !steps.contains_key(document.run.step.as_str()) {
            return Err("expected the current step among the run steps");
        }
        let mut effects = BTreeSet::new();
        for effect in &document.effects {
            let Some(step) = steps.get(effect.step.as_str()) else {
                return Err("expected each effect to name a run step");
            };
            let consistent = match effect.state {
                EffectState::Unknown => step.uncertain,
                EffectState::Accepted => !step.uncertain && step.state == "delivered",
            };
            if !effects.insert(effect.step.as_str()) || !consistent {
                return Err("expected one effect consistent with its run step");
            }
        }
        let mut waits = BTreeSet::new();
        for wait in &document.waits {
            if !steps.contains_key(wait.step.as_str()) || !waits.insert(wait.step.as_str()) {
                return Err("expected one wait per waiting run step");
            }
        }
        let mut visits = BTreeSet::new();
        for notice in &document.reminders {
            if !(1..=256).contains(&notice.visit) || !visits.insert((&notice.step, notice.visit)) {
                return Err("expected one reminder per wait visit");
            }
        }
        Ok(Self {
            run: document.run,
            follow_up: document.follow_up,
            reminders: document.reminders,
            steps: document.steps,
            effects: document.effects,
            waits: document.waits,
            recovery: document.recovery,
            receipt_check: document.receipt_check,
        })
    }
}

/// The closed effective states accepted by the run-list filter.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RunListState {
    Running,
    Finished,
    Failed,
    Cancelled,
    CancelledAfterEffect,
    Expired,
    Attention,
    CancelRequested,
}

impl RunListState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Finished => "finished",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::CancelledAfterEffect => "cancelled-after-effect",
            Self::Expired => "expired",
            Self::Attention => "attention",
            Self::CancelRequested => "cancel-requested",
        }
    }
}

/// Whose turn a followed BReg Proposal showed at its last answered read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalTurn {
    Party,
    Official,
    Nobody,
}

impl ProposalTurn {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Party => "party",
            Self::Official => "official",
            Self::Nobody => "nobody",
        }
    }
}

/// The order of a run list.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RunListOrder {
    /// The newest admission first.
    #[default]
    Admitted,
    /// The nearest time limit first, and only runs that have not ended.
    Deadline,
}

/// What a run ran out of.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RanOut {
    /// The time limit of a wait. The run can have gone on since.
    Wait,
    /// The time limit of the case.
    Case,
}

impl RanOut {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Wait => "wait",
            Self::Case => "case",
        }
    }
}

/// One caller-controlled page request. A continuation must preserve every
/// filter that produced its cursor, and the order. `proposal` selects runs
/// waiting on that Proposal; `turn` selects runs whose Proposal wait last showed that turn;
/// `outcome` selects runs that finished with that workflow outcome, matched
/// exactly.
///
/// Build it with [`RunListQuery::new`] and the `with_*` methods, or set its
/// fields afterwards. A later filter is a new field, so a struct literal is
/// refused:
///
/// ```compile_fail
/// use registry_coordinator_client::RunListQuery;
///
/// let _ = RunListQuery {
///     limit: 20,
///     cursor: None,
///     state: None,
///     attention: None,
///     proposal: None,
///     turn: None,
///     outcome: None,
///     office: None,
///     unknown_reminders: false,
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RunListQuery {
    pub limit: u32,
    pub cursor: Option<String>,
    pub state: Option<RunListState>,
    pub attention: Option<bool>,
    pub proposal: Option<Uuid>,
    pub turn: Option<ProposalTurn>,
    pub outcome: Option<String>,
    pub office: Option<String>,
    /// Select only runs with unconfirmed reminders or correction notices.
    pub unknown_reminders: bool,
    /// Select only runs with a correction notice that has not gone out yet.
    pub retry_reminders: bool,
    /// Select only runs with a reminder or correction notice that was not
    /// sent. A query takes at most one of the three.
    pub rejected_reminders: bool,
    pub workflow: Option<String>,
    /// The whole reference of a case. It is for the operators of a workflow and
    /// is never sent in the address.
    pub case_reference: Option<SearchedReference>,
    /// A computed revision. It needs `workflow`.
    pub workflow_revision: Option<String>,
    /// The step where the run is now. It needs `workflow`.
    pub step: Option<String>,
    /// An exact failure code, or `none` for runs without one.
    pub failure_code: Option<String>,
    /// Whether the result of the current step is unknown.
    pub uncertain: Option<bool>,
    /// Select only runs that have not ended, or that ended with an unknown
    /// result or an unconfirmed reminder. Needs inspection access.
    pub current: bool,
    /// Select only runs that wait now for an answer at their current step.
    /// Needs inspection access.
    pub waiting: bool,
    /// Select only runs that have not ended and whose limit is before this.
    pub deadline_before: Option<DateTime<Utc>>,
    /// Select only waiting runs whose wait ends before this. Needs inspection
    /// access.
    pub wait_ends_before: Option<DateTime<Utc>>,
    /// Select only runs that ran out of this in the period from `ran_out_after`
    /// until `ran_out_before`, which it needs. Needs inspection access.
    pub ran_out: Option<RanOut>,
    /// The step where the run was then. It needs `ran_out` and `workflow`.
    pub ran_out_step: Option<String>,
    pub ran_out_after: Option<DateTime<Utc>>,
    /// At most 31 days after `ran_out_after`, and not part of the period.
    pub ran_out_before: Option<DateTime<Utc>>,
    /// Select only runs with an open handover. With `office`, leave out its
    /// stopped runs. Needs inspection access.
    pub open_work: bool,
    pub order: RunListOrder,
}

impl RunListQuery {
    #[must_use]
    pub fn new(limit: u32) -> Self {
        Self {
            limit,
            cursor: None,
            state: None,
            attention: None,
            proposal: None,
            turn: None,
            outcome: None,
            office: None,
            unknown_reminders: false,
            retry_reminders: false,
            rejected_reminders: false,
            workflow: None,
            case_reference: None,
            workflow_revision: None,
            step: None,
            failure_code: None,
            uncertain: None,
            current: false,
            waiting: false,
            deadline_before: None,
            wait_ends_before: None,
            ran_out: None,
            ran_out_step: None,
            ran_out_after: None,
            ran_out_before: None,
            open_work: false,
            order: RunListOrder::Admitted,
        }
    }
    #[must_use]
    pub fn with_cursor(mut self, value: impl Into<String>) -> Self {
        self.cursor = Some(value.into());
        self
    }
    #[must_use]
    pub fn with_state(mut self, value: RunListState) -> Self {
        self.state = Some(value);
        self
    }
    #[must_use]
    pub fn with_attention(mut self, value: bool) -> Self {
        self.attention = Some(value);
        self
    }
    #[must_use]
    pub fn with_proposal(mut self, value: Uuid) -> Self {
        self.proposal = Some(value);
        self
    }
    #[must_use]
    pub fn with_turn(mut self, value: ProposalTurn) -> Self {
        self.turn = Some(value);
        self
    }
    #[must_use]
    pub fn with_outcome(mut self, value: impl Into<String>) -> Self {
        self.outcome = Some(value.into());
        self
    }
    /// Include open work for this office, even if the run has finished.
    #[must_use]
    pub fn with_office(mut self, value: impl Into<String>) -> Self {
        self.office = Some(value.into());
        self
    }
    /// Require at least one unconfirmed reminder. Includes closed runs
    /// without a handover. The caller needs workflow inspection access.
    #[must_use]
    pub fn with_unknown_reminders(mut self) -> Self {
        self.unknown_reminders = true;
        self
    }
    /// Require a correction notice that has not gone out yet, for example
    /// while Messaging is unavailable. Coordinator sends it later. The caller
    /// needs workflow inspection access.
    #[must_use]
    pub fn with_retry_reminders(mut self) -> Self {
        self.retry_reminders = true;
        self
    }
    /// Require at least one reminder or correction notice that was not sent.
    /// Includes closed runs. The caller needs workflow inspection access.
    #[must_use]
    pub fn with_rejected_reminders(mut self) -> Self {
        self.rejected_reminders = true;
        self
    }
    #[must_use]
    pub fn with_workflow(mut self, value: impl Into<String>) -> Self {
        self.workflow = Some(value.into());
        self
    }
    /// Select the cases with exactly this reference. There is no search by a
    /// part of it.
    #[must_use]
    pub fn with_case_reference(mut self, value: impl Into<SearchedReference>) -> Self {
        self.case_reference = Some(value.into());
        self
    }
    #[must_use]
    pub fn with_workflow_revision(mut self, value: impl Into<String>) -> Self {
        self.workflow_revision = Some(value.into());
        self
    }
    #[must_use]
    pub fn with_step(mut self, value: impl Into<String>) -> Self {
        self.step = Some(value.into());
        self
    }
    #[must_use]
    pub fn with_failure_code(mut self, value: impl Into<String>) -> Self {
        self.failure_code = Some(value.into());
        self
    }
    #[must_use]
    pub fn with_uncertain(mut self, value: bool) -> Self {
        self.uncertain = Some(value);
        self
    }
    #[must_use]
    pub fn with_current(mut self) -> Self {
        self.current = true;
        self
    }
    #[must_use]
    pub fn with_waiting(mut self) -> Self {
        self.waiting = true;
        self
    }
    #[must_use]
    pub fn with_deadline_before(mut self, value: DateTime<Utc>) -> Self {
        self.deadline_before = Some(value);
        self
    }
    #[must_use]
    pub fn with_wait_ends_before(mut self, value: DateTime<Utc>) -> Self {
        self.wait_ends_before = Some(value);
        self
    }
    /// Select runs that ran out of `value` from `after` until `before`, at most
    /// 31 days later.
    #[must_use]
    pub fn with_ran_out(
        mut self,
        value: RanOut,
        after: DateTime<Utc>,
        before: DateTime<Utc>,
    ) -> Self {
        self.ran_out = Some(value);
        self.ran_out_after = Some(after);
        self.ran_out_before = Some(before);
        self
    }
    /// Select by the step where the run was when it ran out of time.
    #[must_use]
    pub fn with_ran_out_step(mut self, value: impl Into<String>) -> Self {
        self.ran_out_step = Some(value.into());
        self
    }
    #[must_use]
    pub fn with_open_work(mut self) -> Self {
        self.open_work = true;
        self
    }
    #[must_use]
    pub fn with_order(mut self, value: RunListOrder) -> Self {
        self.order = value;
        self
    }
}

/// One stable page of runs the caller may read, in the requested order.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RunList {
    pub runs: Vec<RunStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// What the run counts look at. The default covers every workflow that the
/// caller may inspect, limits in the next 24 hours, waits that end in the next
/// two days, and runs that ran out of time in the last seven days.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RunCountQuery {
    pub workflow: Option<String>,
    pub deadline_before: Option<DateTime<Utc>>,
    pub wait_ends_before: Option<DateTime<Utc>>,
    /// The period of `RunCounts::ran_out`: both times or none, and at most 31
    /// days apart.
    pub ran_out_after: Option<DateTime<Utc>>,
    pub ran_out_before: Option<DateTime<Utc>>,
}

impl RunCountQuery {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    #[must_use]
    pub fn with_workflow(mut self, value: impl Into<String>) -> Self {
        self.workflow = Some(value.into());
        self
    }
    #[must_use]
    pub fn with_deadline_before(mut self, value: DateTime<Utc>) -> Self {
        self.deadline_before = Some(value);
        self
    }
    #[must_use]
    pub fn with_wait_ends_before(mut self, value: DateTime<Utc>) -> Self {
        self.wait_ends_before = Some(value);
        self
    }
    #[must_use]
    pub fn with_ran_out_period(mut self, after: DateTime<Utc>, before: DateTime<Utc>) -> Self {
        self.ran_out_after = Some(after);
        self.ran_out_before = Some(before);
        self
    }
}

/// Current runs, office work, unconfirmed reminders and runs that ran out of
/// time. One run can be in each
/// of these numbers, so do not add them up. Each opens its own runs through a
/// [`RunListQuery`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RunCounts {
    pub observed_at: DateTime<Utc>,
    pub scope: CountScope,
    /// More groups, offices or steps exist than the answer holds. It keeps
    /// stopped runs first and then the nearest time limit, the oldest office
    /// work, and the steps with the most runs.
    pub truncated: bool,
    /// The time that `deadline_soon` used.
    pub deadline_before: DateTime<Utc>,
    /// The time that `ending_soon` used.
    pub wait_ends_before: DateTime<Utc>,
    pub groups: Vec<RunGroup>,
    pub office_work: Vec<OfficeWorkCount>,
    /// Runs, not reminders. `with_unknown_reminders` lists them.
    pub runs_with_unconfirmed_reminder: u64,
    pub ran_out: RanOutCounts,
}

/// The runs that ran out of time from `from` until `to`, among the runs still
/// kept.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RanOutCounts {
    pub from: DateTime<Utc>,
    /// Not part of the period.
    pub to: DateTime<Utc>,
    pub steps: Vec<RanOutStep>,
}

/// Runs, not visits, by the step where they were when they ran out of time.
/// `with_ran_out` and `with_ran_out_step` list them.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RanOutStep {
    pub workflow: String,
    pub workflow_label: Option<String>,
    pub workflow_revision: String,
    pub step: String,
    pub step_label: Option<String>,
    /// Includes runs that reached their limit with an unknown result.
    pub by_case_limit: u64,
    pub by_wait_limit: u64,
}

/// The workflows that the counts cover: those that the caller may inspect.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CountScope {
    pub workflows: Vec<String>,
}

/// Current runs with the same workflow, revision, step, state, failure code
/// and doubt.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RunGroup {
    pub workflow: String,
    pub workflow_label: Option<String>,
    pub workflow_revision: String,
    pub step: String,
    pub step_label: Option<String>,
    pub state: String,
    pub failure_code: Option<String>,
    pub uncertain: bool,
    /// The configured name of the connection that the step calls.
    pub connection: Option<String>,
    pub count: u64,
    pub earliest_admitted_at: DateTime<Utc>,
    pub latest_admitted_at: DateTime<Utc>,
    pub earliest_stopped_at: Option<DateTime<Utc>>,
    pub latest_stopped_at: Option<DateTime<Utc>>,
    /// `None` for runs that have ended.
    pub nearest_deadline_at: Option<DateTime<Utc>>,
    /// Runs whose limit is before `RunCounts::deadline_before`.
    pub deadline_soon: u64,
    pub waiting: WaitingCount,
}

/// The runs of a group that wait now for an answer at their step.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WaitingCount {
    pub count: u64,
    pub oldest_started_at: Option<DateTime<Utc>>,
    /// Waits that end before `RunCounts::wait_ends_before`.
    pub ending_soon: u64,
}

/// The open handovers of one office in one workflow.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfficeWorkCount {
    pub workflow: String,
    /// `None` when the newest open work of the office cannot be read.
    pub office: Option<String>,
    pub office_label: Option<String>,
    pub count: u64,
    pub oldest_recorded_at: DateTime<Utc>,
}

/// One page of what happened to a run, oldest first.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RunHistory {
    #[serde(deserialize_with = "run_id")]
    pub run_id: Uuid,
    pub workflow: String,
    /// The revision that the run was admitted with, and keeps.
    pub workflow_revision: String,
    /// Whether the history begins with the start of the run.
    pub complete: bool,
    pub items: Vec<HistoryEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// One thing that happened to a run. A later Coordinator can answer with a
/// `kind` or a `cause` that this client does not know.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub recorded_at: DateTime<Utc>,
    pub kind: String,
    pub step: String,
    pub step_label: Option<String>,
    /// Counts repeated calls, waits and corrections of the same step, from 1.
    pub visit: Option<u32>,
    /// The attempts of a call, or how often a wait read its service.
    pub attempts: Option<u32>,
    /// The next step, the action, the state, or what a check found.
    pub result: Option<String>,
    /// The label of the step in `result`, when `result` is the next step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_label: Option<String>,
    pub cause: Option<String>,
    pub reason_code: Option<String>,
    pub operator_reference: Option<String>,
}

/// The runtime accepted a same-command retry; the worker has not run it yet.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RetryScheduled {
    #[serde(deserialize_with = "run_id")]
    pub run_id: Uuid,
    /// Always `retry-scheduled`; any other answer is refused as a protocol failure.
    pub status: String,
}

/// The exact inspected step and generation a conditional same-command retry
/// must still match when Coordinator accepts it.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ExpectedRetry {
    pub step: String,
    pub generation: i64,
    /// The failure code of the inspected run. Coordinator requires it for
    /// `caller-changed`, `database-changed`, `repeat-too-late` and
    /// `send-record-missing`: it says
    /// that somebody looked at the receiver, and the command goes out again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

// Both native bindings decode this input. A derived decoder alone also accepts
// a positional array, which does not name the fields being confirmed.
impl<'de> Deserialize<'de> for ExpectedRetry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(remote = "ExpectedRetry", deny_unknown_fields)]
        struct Fields {
            step: String,
            generation: i64,
            #[serde(default, deserialize_with = "present")]
            code: Option<String>,
        }
        // A null must not weaken the confirmation.
        fn present<'de, D: serde::Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<String>, D::Error> {
            String::deserialize(deserializer).map(Some)
        }

        let fields = serde_json::Map::deserialize(deserializer)?;
        Fields::deserialize(fields).map_err(serde::de::Error::custom)
    }
}

/// What the inspection showed before a cancel, which cannot be undone.
/// Coordinator refuses the cancel when any of it has changed.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ExpectedCancel {
    pub step: String,
    pub generation: i64,
    /// Whether the run was held with `definition-refused`. A held run ends
    /// without the cancel route of its workflow.
    pub held: bool,
    /// Ends a run whose command is in doubt, because somebody looked for its
    /// effect there. Takes an operator reference. Nothing is sent again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked: Option<Checked>,
    /// The attempt of the step from the inspection, always and only with
    /// `checked`. A repeat that Coordinator makes by itself raises it and keeps
    /// the generation, and then somebody has to look again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<i16>,
}

/// Where a person looked for the effect of a command in doubt.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Checked {
    /// The service that the command was sent to. Refused for a payout.
    Receiver,
    /// The payment provider's own statement. Only for a payout.
    PaymentProvider,
}

impl<'de> Deserialize<'de> for ExpectedCancel {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(remote = "ExpectedCancel", deny_unknown_fields)]
        struct Fields {
            step: String,
            generation: i64,
            held: bool,
            #[serde(default, deserialize_with = "present")]
            checked: Option<Checked>,
            #[serde(default, deserialize_with = "present")]
            attempt: Option<i16>,
        }
        // A null must not turn this into an ordinary cancel.
        fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
            deserializer: D,
        ) -> Result<Option<T>, D::Error> {
            T::deserialize(deserializer).map(Some)
        }

        let fields = serde_json::Map::deserialize(deserializer)?;
        Fields::deserialize(fields).map_err(serde::de::Error::custom)
    }
}

// Inputs and authored outputs can carry protected source values. Debug is
// intentionally not derived for those documents.

// Response size is bounded by the client; diagnostic paths may include the root.
fn failure_path<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let value = Option::<String>::deserialize(deserializer)?;
    if value.as_deref().is_none_or(|path| {
        path.is_empty()
            || path.starts_with('/')
                && path
                    .split('~')
                    .skip(1)
                    .all(|escaped| escaped.starts_with(['0', '1']))
    }) {
        Ok(value)
    } else {
        Err(serde::de::Error::custom(
            "expected an RFC 6901 JSON Pointer",
        ))
    }
}

fn run_id<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Uuid, D::Error> {
    let value = Uuid::deserialize(deserializer)?;
    if value.is_nil() {
        Err(serde::de::Error::custom("expected a nonnil run identity"))
    } else {
        Ok(value)
    }
}

fn operation_version<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let value = u32::deserialize(deserializer)?;
    if value == 0 {
        Err(serde::de::Error::custom(
            "expected a positive catalog operation version",
        ))
    } else {
        Ok(value)
    }
}

fn run_state<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    RunListState::deserialize(serde::de::value::StrDeserializer::<D::Error>::new(&value))
        .map(|state| state.as_str().to_owned())
        .map_err(|_| serde::de::Error::custom("expected a closed effective run state"))
}

fn revision<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    if value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    }) {
        Ok(value)
    } else {
        Err(serde::de::Error::custom(
            "expected a computed workflow contract revision",
        ))
    }
}
