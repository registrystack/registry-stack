// SPDX-License-Identifier: Apache-2.0
//! Coordinator-owned durable rows, driven by the shared Dispatch lease engine.

use crate::{
    brake::{Asks, Heard, Reply, Rule},
    calendar_trigger::{CalendarSchedule, CalendarTriggerError},
    case_reference::{CaseReference, CaseReferenceValue},
    definition::{
        CompletionKind, Definition, DefinitionCache, ReviewIdentities, Step, DEFINITION_REFUSED,
        HELD_RUN_ADVICE,
    },
    kept::in_lane,
    metrics::{ConnectionLoad, DispatchDepth, Metrics, RunHolds, RunOutcome},
    protected_state::StateKeys,
    protocol::{
        CallRequest, HoldDetail, ProposalObservation, ReceiptCheck, RegisterChange, RepeatWindow,
    },
    runtime::ConnectionConfig,
    stop_log::{StopLog, StoppedRun},
    CoordinatorError, Result,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use deadpool_postgres::{Hook, HookError, Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use registry_platform_audit::{AuditEntry, AuditProfile, AuditRequest, AuditWriter};
use registry_platform_crypto::domain_separated_sha256;
use registry_platform_dispatch::postgres::{
    enqueue, AttemptAudit, Claim, ClaimMaintenance, ClaimRefusal, Decoded, DispatchConfig,
    DispatchConnection, DispatchEvent, DispatchOutcome, DispatchSql, DispatchStore, Dispatcher,
    Disposition, ExpirySql, Fence, FinishError, JobKey, JobState, JobTable, LeasedJob,
    PooledClient, ReplayAudit, SelectSql, TargetAction, Transition, TransitionAudit,
    TransitionOutcome,
};
use registry_platform_dispatch::{
    AttemptTimeoutBound, Backoff, DispatchError, Jitter, JobPolicy, RetrySchedule, Sent,
    UncertainOutcome,
};
use registry_platform_metrics::{
    sample_error_class, ScrapeDeadline, CLASS_NO_TIME_LEFT, CLASS_POOL,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, SystemTime},
};
use tokio_postgres::{NoTls, Row, Transaction};
use uuid::Uuid;

use checked_start::CheckedStart;

mod action_runs;
mod case_reference;
mod check_now;
mod checked_start;
mod confirmation;
mod continuity;
mod find;
mod held;
mod history;
pub use find::{
    CountScope, OfficeWorkCount, RanOutCounts, RanOutStep, RunCountQuery, RunCounts, RunGroup,
    WaitingCount,
};
#[cfg(test)]
pub(crate) use history::HISTORY_KINDS;
pub(crate) use history::HISTORY_TABLE;
pub use history::{HistoryEntry, RunHistory};
mod late;
mod near_limit;
pub(crate) use continuity::NOTICE_UNCONFIRMED;
pub use continuity::{FollowUpStatus, ReminderStatus, ResolvedBy, RevisionStatus};
mod processes;
pub use processes::ServingProcess;
pub(crate) use processes::{session_name, SessionMode};
mod readiness;
mod recovery;
mod sent;
pub use check_now::CheckNowAnswer;
pub use recovery::{DoctorStatus, HeldRun, ProposalWaitsByTurn, HELD_RUNS_LISTED};
pub(crate) use sent::{Sending, AUDIT_UNAVAILABLE, DATABASE_UNREAD, REFUSALS as SEND_REFUSALS};

enum InspectionBinding<'a> {
    RecordedOrRuntime(&'a crate::runtime::RuntimeConfig),
    Supplied(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StepCancelIntent {
    None,
    Ordinary,
    AuthoredPending,
}

impl StepCancelIntent {
    pub(super) fn for_step(
        cancel_requested: bool,
        authored_cancel_pending_step: Option<&str>,
        step: &str,
    ) -> Self {
        if cancel_requested {
            Self::Ordinary
        } else if authored_cancel_pending_step == Some(step) {
            Self::AuthoredPending
        } else {
            Self::None
        }
    }
}

/// The control row and ledger identify one complete layout. Every worker
/// transaction requires the same version that created the namespace.
///
/// One number names one layout. Version 13 is not released yet, so another
/// change may still join it, as long as both reach `main` together. Once `main`
/// has version 13, the next change of the layout takes 14.
pub(crate) const SCHEMA_VERSION: i32 = 13;

/// Identifies a namespace whose tables this runtime created and owns.
const NAMESPACE_MARKER: &str = "registry-coordinator protected-state";

/// Current Coordinator audit journal schema (clear `reasonCode` and optional
/// `operatorReference` on recovery requests).
pub const AUDIT_SCHEMA: &str = "registry-coordinator/audit/v2";

/// Decode a Coordinator audit journal line. Tamper evidence comes from the
/// deployment's append-only journal shipping.
pub fn parse_audit_entry(line: &[u8]) -> Result<registry_platform_audit::StoredAuditEntry> {
    let entry = registry_platform_audit::AuditSegments::parse_line(line)
        .map_err(|_| refused("audit-unavailable", "audit journal line is invalid"))?;
    if entry.schema != AUDIT_SCHEMA {
        return Err(refused(
            "audit-unavailable",
            "audit journal entry schema is unsupported",
        ));
    }
    Ok(entry)
}

/// Compiled definitions one process keeps: every flow a deployment serves
/// (at most sixteen) plus the earlier snapshots its in-flight runs carry.
const DEFINITION_CACHE_LIMIT: usize = 64;

/// How long a caller waits for a free session, a new session takes to connect,
/// and an idle session takes to prove it still answers before it is replaced.
const POOL_TIMEOUT: Duration = Duration::from_secs(5);

/// How long admission and `plan` transactions wait for `admission_lock` (or
/// control locks) before failing fast instead of piling up or exhausting the
/// connection pool.
pub(super) const ADMISSION_LOCK_TIMEOUT: &str = "2s";

/// The run-level terms of the claim predicate, as `run` columns. The worker's
/// claim and the oldest-due gauge both use them, so the gauge measures only
/// work the worker can pick up. A run held for a refused definition is never
/// claimed and never expires. The restore hold is reported separately.
macro_rules! claimable_run {
    () => {
        "NOT run.restore_review_required AND NOT run.cancel_requested AND run.payload_erased_at IS NULL AND run.hold_code IS NULL"
    };
}

/// A step in doubt that is due, but waits, and whose run is near its limit:
/// in the last quarter of its time, and at most one day before the end. The ten
/// minutes keep a short pause from holding anything. Whether the connection is
/// paused is asked beside this, because only this process knows it. Dispatch
/// keeps `unknown` only after an attempt, so a step that a person sent again and
/// that was not tried since is not one of them.
const DOUBT_NEAR_LIMIT: &str = concat!(
    "state.state='pending' AND state.uncertain AND state.attempt>0 AND state.pausable IS NOT NULL AND state.step=run.step
     AND state.next_attempt_at<=transaction_timestamp()-interval '10 minutes'
     AND run.deadline_at>transaction_timestamp()
     AND run.deadline_at-LEAST(interval '1 day',(run.deadline_at-run.admitted_at)/4)<=transaction_timestamp()
     AND NOT control.restore_hold AND ",
    claimable_run!()
);

/// The columns that [`decode`] reads, in its order.
macro_rules! job_columns {
    () => {
        "run.snapshot, run.input, run.outputs, run.deadline_at, run.binding_digest, state.command, state.uncertain, state.receipt_expired, run.deadline_at > transaction_timestamp(), state.pure, run.start_identity, run.cancel_requested, control.restore_hold, run.owner_hash, run.restore_review_required, run.authored_cancel_requested, run.authored_cancel_pending_step, run.service_deadline_at, state.failure_code, state.connection, state.pausable, state.sent AS prior_send"
    };
}
macro_rules! job_joins {
    () => {
        "JOIN {schema}.runs AS run ON run.run_id = state.run_id JOIN {schema}.control AS control ON control.id"
    };
}
/// The same columns for tests that build a job record themselves.
#[doc(hidden)]
pub const JOB_COLUMNS: &str = job_columns!();
const SELECT: SelectSql = SelectSql {
    columns: JOB_COLUMNS,
    joins: job_joins!(),
    predicate: "true",
};
/// A lapsed step, with the times of its wait where it has one.
const SELECT_LAPSED: SelectSql = SelectSql {
    columns: concat!(
        job_columns!(),
        ", wait.not_before AS wait_not_before, wait.timeout_at AS wait_timeout_at, transaction_timestamp() AS lapsed_now"
    ),
    joins: concat!(
        job_joins!(),
        " LEFT JOIN {schema}.completion_waits AS wait ON wait.run_id = state.run_id AND wait.step = state.step"
    ),
    predicate: "true",
};

#[derive(Clone)]
pub struct Store {
    pool: Pool,
    database: String,
    namespace: String,
    table: JobTable,
    replay_binding: Option<String>,
    replay_actor: Option<Actor>,
    replay_reason: Option<crate::reason::CoordinatorReason>,
    replay_named: Option<&'static str>,
    /// When the wait that is replayed is due.
    replay_due: Option<DateTime<Utc>>,
    security: Arc<StoreSecurity>,
    admission_key_marker: Arc<str>,
    flows_digest: Option<String>,
    /// The mark of the connection settings that this process serves with. A
    /// store that serves nothing has none, and compares none.
    settings: Option<String>,
    /// What this process does with its database sessions, and their name.
    session: Option<(SessionMode, String)>,
    /// The configured connections, the only ones that a metric may name.
    connections: Arc<BTreeMap<String, ConnectionFacts>>,
    definitions: Arc<DefinitionCache>,
    metrics: Arc<Metrics>,
    stops: Arc<StopLog>,
    /// This copy only records what a call did that the store let go. See
    /// [`Self::recording`].
    recording: bool,
    /// What each attempt or transition of the current dispatch pass left to
    /// count or log, by job, until Dispatch reports whether its transaction
    /// committed. Each dispatcher starts with its own empty map, so an entry
    /// whose commit was never reported ends with that dispatcher.
    settling: Arc<Mutex<BTreeMap<SettlingKey, Settling>>>,
}

/// What the steps of one connection need from the runtime file.
#[derive(Clone, Copy)]
struct ConnectionFacts {
    /// How long one attempt may last.
    attempt_timeout: Duration,
    /// How long the service recognises a key, from `repeatedCommand`.
    key_recognized_hours: Option<u32>,
}

/// A run, its step, and the lease of the attempt that wrote it. A transition
/// that Dispatch makes itself has no lease.
type SettlingKey = (Uuid, String, Option<Uuid>);

/// What a dispatch transaction wrote for a run, until its commit is known.
struct Settling {
    /// The terminal state to count.
    outcome: Option<RunOutcome>,
    /// The run to log, when it needs a person.
    stopped: Option<StoppedRun>,
    /// The messages about a correction that ended without going out.
    untold: Vec<StoppedRun>,
}

/// The entry in the list of a lane claim that leaves only the steps that call
/// nobody. It cannot be the name of a connection.
pub(crate) const EVERY_CONNECTION: &str = "*";

/// The entry in the list of a lane claim for one rule of the brake. It cannot
/// be the name of a connection.
pub(crate) fn brake_rule((connection, asks, rule): (&str, Asks, Rule)) -> String {
    let mark = match rule {
        Rule::HoldBack => '!',
        Rule::NewestFirst => '^',
    };
    format!("{}{mark}{connection}", asks.as_str())
}

/// See [`Store::lane_dispatchers`].
pub(crate) struct LaneDispatchers {
    claiming: Dispatcher<Store>,
    recording: Dispatcher<Store>,
    /// Shares what an attempt left to count with both dispatchers.
    store: Store,
}

impl LaneDispatchers {
    /// Lease the oldest due step whose connection is not in `full`.
    pub(crate) async fn claim(
        &self,
        maintenance: ClaimMaintenance,
        full: Vec<String>,
    ) -> std::result::Result<Claim<Job>, DispatchError> {
        self.store
            .may_claim()
            .map_err(|_| DispatchError::Unavailable)?;
        self.claiming.claim_with_values(maintenance, full).await
    }

    pub(crate) async fn finish(
        &self,
        job: &LeasedJob<Job>,
        sent: Sent<Detail>,
    ) -> std::result::Result<DispatchOutcome, FinishError> {
        let dispatcher = if job.job.let_go() {
            &self.recording
        } else {
            &self.claiming
        };
        let finished = dispatcher.finish_or_reason(job, sent).await;
        if finished.is_err() {
            // Dispatch reports nothing about a transaction that did not commit.
            self.store
                .settle(job.key.id(), job.key.part(), Some(job.lease_token), false);
        }
        finished
    }
}

/// Construct only from a token verified and authorized by the service boundary.
#[derive(Clone)]
pub struct Actor {
    pub issuer: String,
    pub subject: String,
    pub client_id: String,
    pub operator: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ActingForBasis {
    Starter,
    Context,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActingForPair {
    issuer: String,
    pub(crate) subject: String,
    pub(crate) party: Uuid,
    basis: ActingForBasis,
}

/// The encrypted snapshot is a bare string for unpaired runs. A paired run
/// seals the same text and the verified pair together, outside user JSON.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum RunSnapshot {
    Unpaired(String),
    Paired(String, ActingForPair),
    Continuation {
        definition: String,
        authority: Box<late::Disposition>,
    },
}

impl RunSnapshot {
    pub(crate) fn receipt_only(&self, operation: crate::protocol::Operation) -> bool {
        matches!(self, Self::Continuation { .. })
            && operation == crate::protocol::Operation::InvokeBregAction
    }
    /// The ending of the original run that a linked run continues.
    fn ending(&self) -> Option<&str> {
        match self {
            Self::Continuation { authority, .. } => Some(&authority.ending),
            _ => None,
        }
    }
    fn new(snapshot: String, pair: Option<&ActingForPair>) -> Self {
        match pair {
            None => Self::Unpaired(snapshot),
            Some(pair) => Self::Paired(snapshot, pair.clone()),
        }
    }
}

// Definition readers and the shared cache see only the original workflow text.
impl std::ops::Deref for RunSnapshot {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Self::Unpaired(snapshot) | Self::Paired(snapshot, _) => snapshot,
            Self::Continuation { definition, .. } => definition,
        }
    }
}

pub struct StoreSecurity {
    pub database_id: String,
    pub keys: StateKeys,
    pub audit: AuditWriter,
    pub audit_profile: AuditProfile,
}

/// One calendar occurrence admitted by a cursor transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalendarAdmission {
    pub run_id: Uuid,
    pub scheduled_at: DateTime<Utc>,
    /// Due occurrences deliberately skipped before this latest admission.
    pub skipped: u64,
}

/// What one check of a calendar trigger did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CalendarCheck {
    /// Nothing was due, the cursor was first seeded, or another replica holds
    /// the cursor.
    Idle,
    /// The latest due occurrence was admitted.
    Admitted(CalendarAdmission),
    /// The trigger's cron or time zone changed. The cursor moved to the
    /// check's time, and `skipped` due occurrences of the previous schedule
    /// were not admitted.
    Rescheduled { skipped: u64 },
}

/// Safe progress metadata plus the workflow author's declared terminal output.
/// Source records, prepared commands, raw idempotency keys and credentials are omitted.
/// The one field of the start shown here is `case_reference`, to operators only.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunStatus {
    pub run_id: Uuid,
    pub workflow: String,
    /// The authored title of the workflow in the snapshot this run was admitted
    /// on. `None` under the same conditions as `step_label`.
    pub workflow_label: Option<String>,
    /// How the operators of the workflow know this case. `None` for every other
    /// caller, when the workflow names no field for it, after retention erased
    /// the run's payload, or when it cannot be read.
    pub case_reference: Option<CaseReference>,
    pub workflow_revision: String,
    pub binding_digest: String,
    pub step: String,
    /// The authored label of `step` in the workflow snapshot this run was
    /// admitted on. `None` when the step has no label, after retention erased
    /// the run's payload with its snapshot, or when the snapshot cannot be read.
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
    /// An authorized cancellation took or deferred to a wait's authored
    /// `onCancel` path. This does not stop settlement of the in-flight call or
    /// dispatch of that cleanup path.
    pub authored_cancel_requested: bool,
    /// The office that must act on this run now: the one its open handover
    /// names, or the run deadline's while the run is stopped. Operators only.
    /// It says nothing about whether an earlier effect happened.
    pub office: Option<String>,
    /// The name of `office` in the snapshot this run was admitted on. A package
    /// built before office names were kept has none. Operators only.
    pub office_label: Option<String>,
    /// What the last read of a revision wait found when a newer revision does
    /// not answer the correction: `revision-unrecognized` or
    /// `revision-before-request`. The run keeps waiting, and the code stays
    /// after an overdue ending. It names no register value.
    pub revision_finding: Option<String>,
    /// Who closed this run's follow-up work, while its payload is kept. `None`
    /// while the work is open or when the run left none. Operators only.
    pub follow_up_resolved_by: Option<ResolvedBy>,
    /// When the follow-up work of this run was handed to its office. Operators
    /// only.
    pub follow_up_recorded_at: Option<DateTime<Utc>>,
    /// When the run entered the stop that `state` shows. A run that stops again
    /// after a retry has the time of the last stop. `None` while it goes on.
    pub stopped_at: Option<DateTime<Utc>>,
}

/// The shown states in which a run does not go on by itself, as SQL text.
const STOP_STATES: &str =
    "'attention','failed','finished','expired','cancelled','cancelled-after-effect'";
/// The states of a run that has ended, as SQL text. A failed run is not one of
/// them: an operator may still recover it.
const ENDED_STATES: &str = "'finished','expired','cancelled','cancelled-after-effect'";

/// The closed progress states accepted by the run-list filter.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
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
    fn as_str(self) -> &'static str {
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
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProposalTurn {
    Party,
    Official,
    Nobody,
}

impl ProposalTurn {
    fn as_str(self) -> &'static str {
        match self {
            Self::Party => "party",
            Self::Official => "official",
            Self::Nobody => "nobody",
        }
    }
}

/// The order of a run list.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunListOrder {
    /// The newest admission first.
    #[default]
    Admitted,
    /// The nearest time limit first, and only runs that have not ended. A
    /// limit that has passed comes before the others.
    Deadline,
}

impl RunListOrder {
    /// The column of the order, its direction, and the comparison that selects
    /// the runs after a position. The run ID decides between equal times.
    fn sql(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Admitted => ("admitted_at", "DESC", "<"),
            Self::Deadline => ("deadline_at", "ASC", ">"),
        }
    }
}

/// What a run ran out of.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RanOut {
    /// The time limit of a wait. The run can have gone on since.
    Wait,
    /// The time limit of the case.
    Case,
}

/// The optional filters a run-list page applies, all together. A cursor is
/// valid only with the filters and the order that produced it.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunListFilter {
    /// Runs of this workflow.
    pub workflow: Option<String>,
    /// Runs with exactly this case reference, in each workflow of the operator.
    pub case_reference: Option<CaseReferenceValue>,
    /// Runs of this revision. It needs `workflow`.
    pub workflow_revision: Option<String>,
    /// Runs that are at this step now. It needs `workflow`.
    pub step: Option<String>,
    /// Runs with this failure code, or `none` for runs without one.
    pub failure_code: Option<String>,
    /// Whether the result of the current step is unknown.
    pub uncertain: Option<bool>,
    /// Runs that can still need somebody: not ended, or ended with an unknown
    /// result or an unconfirmed reminder.
    pub current: bool,
    /// Runs that wait now for an answer at their current step.
    pub waiting: bool,
    /// Runs that have not ended and whose time limit is before this time.
    pub deadline_before: Option<DateTime<Utc>>,
    /// Waiting runs whose wait ends before this time.
    pub wait_ends_before: Option<DateTime<Utc>>,
    /// Runs that ran out of this in the period from `ran_out_after` until
    /// `ran_out_before`. It needs both.
    pub ran_out: Option<RanOut>,
    /// The step where the run was then. It needs `workflow`.
    pub ran_out_step: Option<String>,
    pub ran_out_after: Option<DateTime<Utc>>,
    pub ran_out_before: Option<DateTime<Utc>>,
    /// Leaves out the stopped runs that `office` selects by itself.
    pub open_work: bool,
    pub order: RunListOrder,
    /// An operator's open follow-up list for this office.
    pub office: Option<String>,
    /// Runs with an unconfirmed message of a wait, even after the run closes.
    pub unknown_reminders: bool,
    /// Runs with a notice of a correction that has not gone out yet.
    pub retry_reminders: bool,
    /// Runs with a message of a wait that was not sent, even after the run closes.
    pub rejected_reminders: bool,
    pub state: Option<RunListState>,
    pub attention: Option<bool>,
    /// Runs waiting on this BReg Proposal.
    pub proposal: Option<Uuid>,
    /// Runs whose Proposal wait last observed this turn.
    pub turn: Option<ProposalTurn>,
    /// Runs that finished with this workflow outcome, matched exactly.
    pub outcome: Option<String>,
}

/// One stable page of caller-visible runs.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunListPage {
    pub runs: Vec<RunStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

const MAX_RUN_LIST_CURSOR_BYTES: usize = 4096;
const RUN_LIST_CURSOR_VERSION: u8 = 3;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunListCursor {
    version: u8,
    /// The time of the last run on the page, in the column of the order.
    at: DateTime<Utc>,
    run_id: Uuid,
    owner: String,
    operator: bool,
    flow_binding: String,
    /// The keyed commitment of every filter and the order, so the cursor names
    /// no Proposal, office or step.
    filter_binding: String,
}

/// Bounded durable step state from Dispatch, without prepared request contents.
#[derive(Clone, Debug, Serialize)]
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
    pub failure_path: Option<String>,
    /// What a person needs to clear a hold: for `in-force-ambiguous`, the
    /// two records in force and the date.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_detail: Option<HoldDetail>,
    /// The configured name of the connection this step calls. For a wait it is
    /// the connection of the step it observes. `None` for a step that calls
    /// nothing, and when the run's definition cannot be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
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

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryStatus {
    /// The specific action for an uncertain conditional write, where the
    /// linked disposition restricts the generic operation's recovery.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<&'static str>,
    pub retry_allowed: bool,
    /// Only an authenticated HTTP caller has a resolved workflow grant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) retry_authorized: Option<bool>,
    pub reason: Option<RetryBlockReason>,
    /// Pinned public contract, not proof of current downstream authority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<crate::operations::OperationIdentity>,
    /// The connection of the current step, as on its `StepStatus`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    /// Time limit for automatic repeats of a command in doubt. Every send
    /// must be covered by the product rule or the service declaration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) repeatable_until: Option<DateTime<Utc>>,
}

/// What a person inspected before a retry.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedRetry {
    pub step: String,
    pub generation: i64,
    /// The failure code that holds the step. A code in `SEND_REFUSALS` has to
    /// be named, because the command may then go out as a new one.
    #[serde(default, deserialize_with = "present")]
    pub code: Option<String>,
}

// Only omission leaves a member out. A null must not weaken a confirmation.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// What a person inspected before a cancel, which cannot be undone. `held` is
/// part of it, because a held run ends without the cancel route of its workflow.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedCancel {
    pub step: String,
    pub generation: i64,
    pub held: bool,
    /// Where the person looked, when the run ends although its command is in
    /// doubt. See `Store::cancel_checked`.
    #[serde(default, deserialize_with = "present")]
    pub checked: Option<Checked>,
    /// The attempt of the step, always and only with `checked`. A repeat by
    /// itself raises it and keeps the generation, and a look from before the
    /// last send says nothing about that send.
    #[serde(default, deserialize_with = "present")]
    pub attempt: Option<i16>,
}

/// Where a person looked for the effect of a command in doubt.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Checked {
    /// The service that the command was sent to. Not for a payout.
    Receiver,
    /// The payment provider's own statement for the instruction of a payout.
    PaymentProvider,
}

impl Checked {
    /// The value of the API, the journal and the history.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Receiver => "receiver",
            Self::PaymentProvider => "payment-provider",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunInspection {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow_up: Option<FollowUpStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reminders: Vec<ReminderStatus>,
    pub run: RunStatus,
    pub steps: Vec<StepStatus>,
    pub effects: Vec<EffectStatus>,
    pub waits: Vec<WaitStatus>,
    pub recovery: RecoveryStatus,
    /// What the receipt check found that this inspection answers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_check: Option<ReceiptCheck>,
}

/// Known acceptance or dispatch ambiguity, without product inputs or receipts.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectStatus {
    pub step: String,
    pub operation: crate::operations::OperationIdentity,
    pub operation_revision: String,
    pub connection: String,
    pub state: EffectState,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectState {
    Accepted,
    Unknown,
}

/// Durable observation budget. Correlation values remain in protected custody.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitStatus {
    pub step: String,
    pub accepted_step: String,
    pub completion: String,
    pub completion_revision: String,
    pub timeout_at: DateTime<Utc>,
    pub next_observation_at: Option<DateTime<Utc>>,
    pub not_before: DateTime<Utc>,
    pub minimum_interval_seconds: u32,
    pub observations: u32,
    pub observation_limit: u32,
    /// What the latest answered read of a followed Proposal showed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_observation: Option<LastObservation>,
    /// The operator's "Open the request" link, when inspection reads the
    /// runtime and the wait's connection configures one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_link: Option<String>,
}

/// The latest read of a followed Proposal. `state_since` is when Coordinator
/// first saw the current state and turn, not when BReg entered it.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LastObservation {
    #[serde(flatten)]
    pub proposal: ProposalObservation,
    pub observed_at: DateTime<Utc>,
    pub state_since: DateTime<Utc>,
}

fn observation_limit(started: DateTime<Utc>, timeout: DateTime<Utc>, interval: u32) -> u32 {
    // Admission and the first successful read are separate instants. A
    // fractional last interval still needs room for the authoritative check.
    let elapsed = (timeout - started).to_std().unwrap_or_default();
    let duration = elapsed.as_secs() + u64::from(elapsed.subsec_nanos() != 0);
    (1 + duration.div_ceil(u64::from(interval.max(WAIT_READ_SPACING_SECONDS)))) as u32
}

/// The permit and the next wake use the same pinned policy. Report checks
/// opt in on the originating read, decisions on the wait itself.
pub(crate) fn requires_final_read(definition: &Definition, step: &str) -> bool {
    let workflow = &definition.workflow;
    workflow.completion_cutoffs.contains(step)
        || workflow.correction_windows.contains_key(step)
        || matches!(workflow.steps.get(step), Some(Step::WaitFor { wait_for, .. })
            if workflow.observation_checks.contains_key(&wait_for.step))
}

/// Whether a wait whose end passed while no worker ran still reads once. A poll
/// of an outside service does so only where its last read is required.
fn reads_after_its_end(definition: &Definition, step: &str) -> bool {
    let steps = &definition.workflow.steps;
    let polls = matches!(steps.get(step), Some(Step::WaitFor { wait_for, .. })
        if matches!(steps.get(&wait_for.step), Some(Step::Call { call, .. })
            if call.operation == crate::protocol::Operation::ExternalGet));
    !polls || requires_final_read(definition, step)
}

#[derive(Clone)]
#[doc(hidden)]
pub struct Job {
    pub snapshot: Value,
    pub input: Value,
    pub outputs: Value,
    pub deadline_at: DateTime<Utc>,
    pub binding_digest: String,
    pub command: Option<Value>,
    pub uncertain: bool,
    pub receipt_expired: bool,
    pub before_deadline: bool,
    pub pure: bool,
    pub start_identity: String,
    pub cancel_requested: bool,
    pub restore_hold: bool,
    pub owner_hash: String,
    pub restore_review_required: bool,
    pub authored_cancel_requested: bool,
    pub authored_cancel_pending_step: Option<String>,
    pub(crate) service_deadline_at: Option<DateTime<Utc>>,
    /// The failure code of the step before this attempt.
    pub(crate) failure_code: Option<String>,
    /// The connection that the step calls, or an empty text.
    connection: Option<String>,
    /// What the step asks of its service, when a pause can hold it back.
    pub(crate) pausable: Option<Asks>,
    /// Whether the store let the call of this attempt go.
    let_go: Arc<AtomicBool>,
    /// What this attempt learned about the service of the connection.
    pub(crate) heard: Arc<OnceLock<Heard>>,
    /// How long one attempt for the connection may last.
    attempt_timeout: Duration,
    /// What permits this particular command to go again without a person.
    pub(crate) repeat: Option<RepeatWindow>,
    /// Bounds scheduling if a product read fails before the next send mark.
    /// Only the locked mark can let the command go out.
    pub(crate) product_repeat_until: Option<DateTime<Utc>>,
}

impl Job {
    /// The connection that the step calls, as the claim reads it. A step
    /// without a recorded one counts as a connection of its own.
    pub(crate) fn connection(&self) -> &str {
        self.connection.as_deref().unwrap_or("?")
    }

    /// Whether the step is in doubt and its service recognises the key, so the
    /// command may go again without a person.
    pub(crate) fn repeats_by_itself(&self) -> bool {
        self.uncertain && self.repeat.is_some()
    }

    /// The shortest pause before a command in doubt goes again by itself. The
    /// first request may still run, so another attempt comes no sooner than one
    /// attempt can last.
    pub(crate) fn pause_before_repeat(&self) -> Duration {
        self.attempt_timeout.max(REPEAT_MINIMUM_PAUSE)
    }

    /// Whether [`Store::before_send`] let the call of this attempt go.
    pub(crate) fn let_go(&self) -> bool {
        self.let_go.load(Ordering::Acquire)
    }

    /// Note how the service replied. `None` notes nothing: the service was not
    /// asked. The first note of an attempt counts.
    pub(crate) fn hear(&self, reply: Option<Reply>, asked: Asks) {
        if let Some(reply) = reply {
            self.heard.get_or_init(|| Heard { reply, asked });
        }
    }
}

pub(crate) struct Payload {
    pub snapshot: RunSnapshot,
    pub input: Value,
    pub outputs: BTreeMap<String, Value>,
    pub review_ids: ReviewIdentities,
    review_history: BTreeMap<String, Vec<Value>>,
    pub command: Option<FrozenCommand>,
}

/// Persist the review identities in the same protected checkpoint as the
/// outputs. `$` cannot occur in a step name. Keep this field out of mappings,
/// and keep the original output representation when there are no corrections.
#[derive(Default, Deserialize, Serialize)]
#[serde(try_from = "BTreeMap<String, Value>")]
struct StoredOutputs {
    #[serde(flatten)]
    review_ids: ReviewIdentities,
    #[serde(rename = "$reviewHistory", skip_serializing_if = "BTreeMap::is_empty")]
    review_history: BTreeMap<String, Vec<Value>>,
    #[serde(flatten)]
    outputs: BTreeMap<String, Value>,
}

// Decode step outputs directly, avoiding a second copy of all retained
// business data in the generic serde flatten buffer on every worker tick.
impl TryFrom<BTreeMap<String, Value>> for StoredOutputs {
    type Error = serde_json::Error;

    fn try_from(mut outputs: BTreeMap<String, Value>) -> std::result::Result<Self, Self::Error> {
        fn take<T: Default + serde::de::DeserializeOwned>(
            outputs: &mut BTreeMap<String, Value>,
            name: &str,
        ) -> serde_json::Result<T> {
            outputs
                .remove(name)
                .map_or_else(|| Ok(T::default()), serde_json::from_value)
        }
        Ok(Self {
            review_ids: ReviewIdentities {
                used: take(&mut outputs, "$reviewIds")?,
                latest: take(&mut outputs, "$latestReviews")?,
            },
            review_history: take(&mut outputs, "$reviewHistory")?,
            outputs,
        })
    }
}

/// The exact request a step dispatches on every attempt, frozen before the
/// first attempt. A prepared command additionally carries opaque evidence
/// owned by its client; these bytes never contain credentials and never grant
/// current authority. An unprepared command is stored as the bare request.
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum FrozenCommand {
    Prepared(PreparedCommand),
    Unprepared(CallRequest),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PreparedCommand {
    request: CallRequest,
    preparation: Vec<u8>,
    /// A submit attempt left a draft in BReg. This belongs to the step,
    /// outside the frozen request and the client's replay evidence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    draft_accepted: bool,
}

impl FrozenCommand {
    pub(crate) fn new(request: CallRequest, preparation: Option<Vec<u8>>) -> Self {
        match preparation {
            Some(preparation) => Self::Prepared(PreparedCommand {
                request,
                preparation,
                draft_accepted: false,
            }),
            None => Self::Unprepared(request),
        }
    }

    pub(crate) fn request(&self) -> &CallRequest {
        match self {
            Self::Prepared(command) => &command.request,
            Self::Unprepared(request) => request,
        }
    }

    pub(crate) fn matches_call(
        &self,
        definition: &Definition,
        call: &crate::definition::Call,
    ) -> bool {
        let request = self.request();
        request.operation == call.operation
            && request.connection == call.connection
            && request.operation_contract == definition.workflow.operation(call).action
    }

    pub(crate) fn preparation(&self) -> Option<&[u8]> {
        match self {
            Self::Prepared(command) => Some(&command.preparation),
            Self::Unprepared(_) => None,
        }
    }

    /// Whether BReg kept the draft of a Proposal that it refused to submit.
    pub(crate) fn left_a_draft(&self) -> bool {
        matches!(self, Self::Prepared(command) if command.draft_accepted)
    }
}

/// Proof that one attempt may call now. Only the store gives one, after it
/// checked the lease, the holds, the cancel and the limit of the run.
#[must_use]
pub struct CallPermit<'a> {
    fence: Fence<'a>,
    marked: bool,
    /// The sealed record of the sends before this one, which the mark replaced.
    before: Option<Value>,
    /// Until when the product or service covers a repeat of this command.
    pub(crate) repeatable_until: Option<DateTime<Utc>>,
}

impl CallPermit<'_> {
    /// Whether this permit is for that attempt. A command also needs the commit
    /// that marks it as sent.
    pub fn allows(&self, attempt: Fence<'_>, command: bool) -> bool {
        self.fence == attempt && (self.marked || !command)
    }

    /// Give the permit up without a call, for `Detail::marked_not_sent`.
    pub(crate) fn unused(self) -> Option<Value> {
        self.before
    }
}

pub(crate) enum ObservationPermit {
    /// Interpret the durable response before reserving an additional provider read.
    Opening {
        interval: i32,
        at_service_deadline: bool,
    },
    Observe {
        timeout_at: DateTime<Utc>,
        observed_at: DateTime<Utc>,
        started_at: DateTime<Utc>,
        timed_out: bool,
        service_deadline: bool,
    },
    Pause {
        seconds: u32,
    },
    TimedOut {
        service_deadline: bool,
    },
    Exhausted,
}

#[derive(Clone)]
#[doc(hidden)]
pub struct Detail {
    pub next: Option<String>,
    pub output: Option<Value>,
    pub outcome: Option<String>,
    pub failure_code: Option<&'static str>,
    pub failure_path: Option<String>,
    /// A definite availability failure exhausted its retries and took the
    /// authored failure edge. The category is persisted on the run while the
    /// successor is current, but never becomes a Step output.
    pub routed_failure: bool,
    pub service_deadline_routed: bool,
    pub uncertain: bool,
    /// An observation needs operator attention without implying an unknown command.
    pub recovery_hold: bool,
    /// Product or transport pause that even an authenticated signal must honor.
    pub observation_pause_seconds: Option<u32>,
    /// Persist the opening observation and its read floor with its interpretation.
    pub(crate) opening_interval: Option<i32>,
    pub receipt_expired: bool,
    /// A delivered mutating call whose typed result proves no product effect
    /// occurred. This matters only when cancellation raced with completion.
    pub completed_without_effect: bool,
    /// BReg accepted the draft before a definite submit failure.
    pub draft_accepted: bool,
    /// This attempt marked its command as sent and then did not send it. Holds
    /// the sealed record that the mark replaced, or none when there was none.
    pub(crate) marked_not_sent: Option<Option<Value>>,
    /// Set by a completed revision read: the code of a newer revision that
    /// does not answer the correction, or none.
    pub(crate) revision_read: Option<Option<&'static str>>,
    /// Seconds until a waiting step reads its result again; set only while
    /// the wait goes on.
    pub recheck_seconds: Option<u32>,
    /// What a read of a followed BReg Proposal showed, kept on the wait.
    pub follow: Option<ProposalObservation>,
    /// Why a held step is held, sealed on its job until the next attempt.
    pub hold_detail: Option<HoldDetail>,
    /// The earlier wait whose result `output` is, when another step
    /// delivered it.
    pub(crate) result_of: Option<String>,
}
impl Detail {
    pub(crate) fn failure(code: &'static str, uncertain: bool) -> Self {
        Self {
            next: None,
            output: None,
            outcome: None,
            failure_code: Some(code),
            failure_path: None,
            routed_failure: false,
            service_deadline_routed: false,
            uncertain,
            recovery_hold: false,
            observation_pause_seconds: None,
            opening_interval: None,
            receipt_expired: false,
            completed_without_effect: false,
            draft_accepted: false,
            marked_not_sent: None,
            revision_read: None,
            recheck_seconds: None,
            follow: None,
            hold_detail: None,
            result_of: None,
        }
    }
}

/// The dispatch job table of the protected state schema in `namespace`.
fn job_table(namespace: &str) -> Result<JobTable> {
    JobTable::new(namespace, "jobs", "run_id", "step").map_err(unavailable)
}

/// All statements for a new namespace, in creation order. The schema pin
/// covers this exact text, including office work and activation history.
pub(crate) fn schema_statements(namespace: &str) -> Result<Vec<String>> {
    let mut statements = vec![
        format!(
            "CREATE SCHEMA {0}; COMMENT ON SCHEMA {0} IS '{1}'",
            namespace, NAMESPACE_MARKER
        ),
        // `hold_code` says why a run is held, and `held_at` since when. They are
        // columns of their own, so that a hold never replaces the state, the
        // failure or the stop time of the run below it. The check bounds the code
        // and names none, because a new reason to hold a run needs no new schema.
        format!("CREATE TABLE {0}.control (
            id boolean PRIMARY KEY CHECK(id), database_id text NOT NULL, schema_version integer NOT NULL CHECK(schema_version={1}),
            restore_hold boolean NOT NULL DEFAULT false, admissions_hold boolean NOT NULL DEFAULT false,
            active_flows_digest text, active_flows jsonb NOT NULL DEFAULT '{{}}', activation_digest text, active_settings text,
            admission_key_commitment text NOT NULL, state_key_commitments jsonb NOT NULL);
            CREATE TABLE {0}.runs (
            run_id uuid PRIMARY KEY, start_identity text UNIQUE NOT NULL, input_digest text NOT NULL, owner_hash text NOT NULL,
            workflow_id text NOT NULL, workflow_version text NOT NULL, definition_digest text NOT NULL,
            snapshot jsonb, input jsonb, outputs jsonb, event_binding text,
            case_reference jsonb, case_reference_key text, CHECK((case_reference IS NULL)=(case_reference_key IS NULL)),
            binding_digest text NOT NULL, step text NOT NULL, state text NOT NULL DEFAULT 'running',
            outcome text, terminal_output jsonb, failure_code text, failure_path text, admitted_at timestamptz NOT NULL, deadline_at timestamptz NOT NULL, service_deadline_at timestamptz, stop_office text, revision_finding text, state_since timestamptz,
            hold_code text CHECK(hold_code ~ '^[a-z][a-z0-9-]{{0,63}}$'), held_at timestamptz,
            CHECK((hold_code IS NULL)=(held_at IS NULL)),
            cancel_requested boolean NOT NULL DEFAULT false, authored_cancel_requested boolean NOT NULL DEFAULT false,
            authored_cancel_pending_step text CHECK(authored_cancel_pending_step IS NULL OR authored_cancel_requested),
            restore_review_required boolean NOT NULL DEFAULT false, completed_at timestamptz, payload_erased_at timestamptz);
            CREATE TABLE {0}.admission_lock (id boolean PRIMARY KEY CHECK(id));
            INSERT INTO {0}.admission_lock VALUES(true);
            CREATE TABLE {0}.calendar_cursors (
            workflow_id text NOT NULL, trigger_id text NOT NULL, workflow_revision text NOT NULL,
            schedule_cron text NOT NULL, schedule_timezone text NOT NULL,
            cursor_at timestamptz NOT NULL, skipped_count bigint NOT NULL DEFAULT 0 CHECK(skipped_count>=0),
            PRIMARY KEY(workflow_id,trigger_id))", namespace, SCHEMA_VERSION),
    ];
    statements.extend(job_table(namespace)?.create_statements());
    // The core job shape is widened by exactly one product state: a
    // zero-attempt hold that restore places before any command is frozen.
    // The table is still empty, so the constraint is replaced, not migrated.
    // The workflow of a job finds the jobs with an unknown result. The
    // connection is the one that the step calls, or an empty text for a step
    // that calls none, so that the lanes can share out their calls. A step is
    // pausable when it can wait while the service of its connection is down,
    // and the column says what it asks of the service.
    // `sent` is the sealed record of the first send, see `sent.rs`.
    statements.push(format!(
        "ALTER TABLE {0}.jobs ADD COLUMN command jsonb,
                ADD COLUMN sent jsonb,
                ADD COLUMN workflow_id text,
                ADD COLUMN connection text,
                ADD COLUMN pausable text CHECK(pausable IN ('read','work')),
                ADD COLUMN uncertain boolean NOT NULL DEFAULT false
                CHECK(NOT uncertain OR workflow_id IS NOT NULL),
                ADD COLUMN receipt_expired boolean NOT NULL DEFAULT false,
                ADD COLUMN pure boolean NOT NULL DEFAULT false,
                ADD COLUMN failure_code text,
                ADD COLUMN failure_path text,
                ADD COLUMN hold_detail jsonb CHECK(hold_detail IS NULL OR failure_code IS NOT NULL),
                DROP CONSTRAINT jobs_shape,
                ADD CONSTRAINT jobs_shape CHECK (({1}) OR (
                state='dead-lettered' AND attempt=0 AND command IS NULL
                AND NOT uncertain AND NOT receipt_expired
                AND next_attempt_at IS NULL AND attempt_started_at IS NULL
                AND lease_expires_at IS NULL AND lease_token IS NULL
                AND delivered_at IS NULL AND expired_at IS NULL
                AND dead_lettered_at IS NOT NULL
                AND failure_code IS NOT DISTINCT FROM 'restore-pre-command-held'))",
        namespace,
        JobTable::shape_predicate()
    ));
    // One row per waiting step while its wait lasts. The key is a keyed
    // hash of the producer's request identifier, so a completion event
    // finds its wait without the identifier being stored in clear. Rows
    // name a job but carry no foreign key: deployment cleanup deletes
    // jobs and runs in its own order. A wait that follows a BReg Proposal
    // keeps only the latest thing a read saw: the Proposal's state, turn,
    // submission version and any hand-off refusal code, when it was read,
    // and when Coordinator first saw that state and turn.
    statements.push(format!(
        "CREATE TABLE {0}.completion_waits (
                run_id uuid NOT NULL, step text NOT NULL, wait_key text NOT NULL,
                timeout_at timestamptz NOT NULL, read_at timestamptz,
                woken_at timestamptz, recheck_at timestamptz,
                started_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                not_before timestamptz NOT NULL DEFAULT transaction_timestamp(),
                observations integer NOT NULL DEFAULT 0 CHECK(observations>=0),
                interval_seconds integer NOT NULL DEFAULT 30 CHECK(interval_seconds BETWEEN 30 AND 86400),
                follows_proposal boolean NOT NULL DEFAULT false,
                last_observation jsonb, observed_at timestamptz, state_since timestamptz,
                CHECK((last_observation IS NULL)=(observed_at IS NULL) AND (observed_at IS NULL)=(state_since IS NULL)),
                CHECK(follows_proposal OR last_observation IS NULL),
                notice_step text, notice_visit integer,
                CHECK((notice_step IS NULL)=(notice_visit IS NULL)),
                PRIMARY KEY (run_id, step));
            CREATE INDEX completion_waits_key_idx ON {0}.completion_waits (wait_key)",
        namespace
    ));
    statements.push(continuity::office_work_schema(namespace));
    statements.push(history::history_schema(namespace));
    statements.push(find::index_statements(namespace));
    statements.push(crate::deployment::activation_ledger_statements(namespace));
    Ok(statements)
}

/// The error class of a driver error: never its text, which can carry query
/// text or row data.
fn database_error_class(error: &tokio_postgres::Error) -> String {
    sample_error_class(
        error.code().map(tokio_postgres::error::SqlState::code),
        error.is_closed(),
    )
}

/// Start a read-only transaction whose server-side `statement_timeout` is the
/// time left before `deadline`, so a slow query is cancelled on the server
/// and not only abandoned by the client. A sample that starts with no time
/// left never gets here: `ScrapeDeadline::run` refuses it first. One that
/// spends the budget waiting for a connection fails here.
async fn begin_sample(
    client: &mut tokio_postgres::Client,
    deadline: ScrapeDeadline,
) -> std::result::Result<tokio_postgres::Transaction<'_>, String> {
    let transaction = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(|error| database_error_class(&error))?;
    let milliseconds = deadline
        .statement_timeout_milliseconds()
        .ok_or_else(|| CLASS_NO_TIME_LEFT.to_owned())?;
    transaction
        .batch_execute(&format!("SET LOCAL statement_timeout = {milliseconds}"))
        .await
        .map_err(|error| database_error_class(&error))?;
    Ok(transaction)
}

fn unavailable(_: impl std::fmt::Display) -> CoordinatorError {
    CoordinatorError::new("store-unavailable", "durable state is unavailable")
}
fn refused(code: &'static str, message: &'static str) -> CoordinatorError {
    CoordinatorError::new(code, message)
}

const RETRY_AFTER_RESTORE: &str = "nothing goes again under a restore hold or a restore review; use `reconcile`, or look at the receiver and end the run";

/// Whether the run is held because its definition was refused. Only the hold
/// has this code: no step fails with it.
fn definition_held(status: &RunStatus) -> bool {
    status.failure_code.as_deref() == Some(DEFINITION_REFUSED)
}

/// Whether the run is held because an office gave an answer that this version
/// does not know. Any other hold of the same step, such as a lapsed lease, says
/// nothing about the answer and can be repeated.
fn holds_unknown_answer(status: &RunStatus, definition: &Definition) -> bool {
    status.failure_code.as_deref() == Some(crate::own_work::OFFICE_POLICY_CHANGED)
        && definition.workflow.reads_own_answer(&status.step)
}

/// The refusal for `retry-same` on held work whose operation must never be
/// sent again after an unknown outcome, or `None` when a retry is allowed.
fn unknown_retry_refusal(operation: crate::protocol::Operation) -> Option<CoordinatorError> {
    if operation.can_retry_after_unknown() {
        return None;
    }
    Some(if operation.is_evaluation() {
        refused("evaluation-uncertain", "the evaluation may have completed remotely; preserve its original request and inspect or cancel the held run without reevaluating")
    } else if operation.supports_read_receipt() {
        refused("mutation-uncertain", "the mutation may have completed remotely; reconcile the held run through its read-only original-request lookup without replaying the effect")
    } else {
        refused("mutation-uncertain", "the unkeyed mutation may have completed remotely; preserve the held run and inspect or cancel it without replaying the effect")
    })
}

/// A process with other connection settings than the applied ones serves
/// nothing. One value stands for all of them, so the refusal cannot say which
/// connection differs, and it shows no value.
pub(crate) fn settings_not_applied() -> CoordinatorError {
    refused(
        "settings-not-applied",
        "Coordinator is not serving. The connections in its runtime.yaml (address, client, scopes or limits) are not the ones that were last applied to this database. No case was ended because of this.",
    )
    .suggest("If you changed runtime.yaml on purpose, run \"coordinatorctl plan\" and then \"coordinatorctl apply\" with this same file, and start Coordinator again. With the Helm chart, these are the Jobs \"plan\" and \"apply\" of coordinator.operation. If you did not change it, this is the wrong file or a second Coordinator: stop it and do not run apply.")
}

fn restore_held() -> CoordinatorError {
    refused("restore-hold", "execution is held until the prior deployment is externally fenced and recovery is reviewed")
}

fn admissions_held() -> CoordinatorError {
    refused("restore-admissions-held","recover complete admission history before enabling starts; inspect known runs while ingress is held")
}

/// A calendar count as the cursor's durable `bigint`.
fn calendar_count(count: u64) -> Result<i64> {
    i64::try_from(count).map_err(|_| {
        refused(
            "calendar-overflow",
            "calendar catch-up exceeds the supported durable count",
        )
    })
}

fn calendar_refused(error: CalendarTriggerError) -> CoordinatorError {
    let code = match error {
        CalendarTriggerError::InvalidExpression | CalendarTriggerError::InvalidTimezone => {
            "calendar-invalid"
        }
        CalendarTriggerError::Overflow => "calendar-overflow",
    };
    CoordinatorError::new(code, error.to_string())
}

impl Store {
    /// Test-only harness with fixed synthetic custody and a discarding audit
    /// writer. Production callers must supply explicit custody and a durable
    /// audit writer through `open`.
    #[cfg(feature = "postgres-test")]
    pub async fn connect(database_url: &str, namespace: &str) -> Result<Self> {
        Self::open(
            database_url,
            namespace,
            StoreSecurity {
                database_id: namespace.to_owned(),
                keys: StateKeys::new(1, BTreeMap::from([(1, [0x11; 32])]), [0x22; 32])?,
                audit: AuditWriter::from_line_sink(
                    Box::new(std::io::sink()),
                    registry_platform_config::Posture::Production,
                ),
                audit_profile: AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
                    vec![0x33; 32],
                ))
                .map_err(unavailable)?,
            },
            None,
        )
        .await
    }

    pub async fn open(
        database_url: &str,
        namespace: &str,
        security: StoreSecurity,
        tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    ) -> Result<Self> {
        let config = open_driver_config(
            database_url,
            tls.is_some(),
            &registry_platform_config::resolve_database_host,
        )?;
        Self::open_config(
            config,
            namespace,
            security,
            tls,
            registry_platform_config::DatabasePoolConfig::effective_maximum_connections(None),
        )
        .await
    }

    /// Open a store whose pool keeps at most `maximum_connections` sessions.
    /// The caller applies any session timeouts to `config` beforehand.
    pub(crate) async fn open_config(
        mut config: tokio_postgres::Config,
        namespace: &str,
        security: StoreSecurity,
        tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
        maximum_connections: usize,
    ) -> Result<Self> {
        if !namespace.starts_with("coordinator_") || namespace.len() > 60 {
            return Err(refused(
                "namespace-invalid",
                "use a dedicated coordinator_ lowercase SQL namespace",
            ));
        }
        let table = job_table(namespace)?;
        if security.database_id.is_empty() || security.database_id.len() > 128 {
            return Err(refused(
                "database-identity-invalid",
                "configure a bounded persistent deployment database identity",
            ));
        }
        let database = config
            .get_dbname()
            .ok_or_else(|| {
                refused(
                    "database-invalid",
                    "name the PostgreSQL database explicitly",
                )
            })?
            .to_owned();
        registry_platform_postgres::set_socket_defaults(&mut config);
        let manager_config = ManagerConfig {
            recycling_method: RecyclingMethod::Verified,
        };
        let manager = match tls {
            Some(tls) => Manager::from_config(config, tls, manager_config),
            None => Manager::from_config(config, NoTls, manager_config),
        };
        let search_path = format!("SET search_path TO {namespace}, pg_catalog");
        let pool = Pool::builder(manager)
            .max_size(maximum_connections)
            .wait_timeout(Some(POOL_TIMEOUT))
            .create_timeout(Some(POOL_TIMEOUT))
            .recycle_timeout(Some(POOL_TIMEOUT))
            .runtime(Runtime::Tokio1)
            .post_create(Hook::async_fn(move |client, _| {
                let search_path = search_path.clone();
                Box::pin(async move {
                    client
                        .batch_execute(&search_path)
                        .await
                        .map_err(HookError::Backend)
                })
            }))
            .build()
            .map_err(unavailable)?;
        // Precompute constant custody markers once at startup so per-transaction
        // verification does not recompute HMAC-SHA256 on every transaction.
        let admission_key_marker: Arc<str> = Arc::from(
            security
                .keys
                .commitment("admission-key-custody", &[security.database_id.as_bytes()]),
        );
        let _ = security.keys.custody_markers(&security.database_id);
        let store = Self {
            pool,
            database,
            namespace: namespace.into(),
            table,
            replay_binding: None,
            replay_actor: None,
            replay_reason: None,
            replay_named: None,
            replay_due: None,
            security: Arc::new(security),
            admission_key_marker,
            flows_digest: None,
            settings: None,
            session: None,
            connections: Arc::default(),
            definitions: Arc::new(DefinitionCache::new(DEFINITION_CACHE_LIMIT)),
            metrics: Arc::default(),
            stops: Arc::default(),
            recording: false,
            settling: Arc::default(),
        };
        let client = store.client().await.map_err(unavailable)?;
        let version: i32 = client
            .query_one("SELECT current_setting('server_version_num')::integer", &[])
            .await
            .map_err(unavailable)?
            .get(0);
        if version < 170000 {
            return Err(refused(
                "database-version",
                "PostgreSQL 17 or later is required",
            ));
        }
        Ok(store)
    }

    /// Fence every state transaction on the flow set this process serves.
    pub fn with_workflows_digest(mut self, digest: String) -> Self {
        self.flows_digest = Some(digest);
        self
    }

    /// Fence every state transaction on the connection settings this process
    /// serves with.
    #[must_use]
    pub(crate) fn with_settings(mut self, mark: String) -> Self {
        self.settings = Some(mark);
        self
    }

    /// A copy that compares no settings, to look at the open runs before the
    /// other settings of this process are refused.
    pub(crate) fn without_settings(&self) -> Self {
        Self {
            settings: None,
            ..self.clone()
        }
    }

    /// Whether `apply` recorded the settings that this process serves with. A
    /// database without a record has no applied settings.
    pub(crate) fn settings_applied(&self, recorded: Option<&str>) -> bool {
        self.settings
            .as_deref()
            .is_none_or(|expected| recorded == Some(expected))
    }

    /// Refuses a claim of a process that was started for recovery. It serves
    /// with settings that nobody compared, so it has to restart first.
    pub(crate) fn may_claim(&self) -> Result<()> {
        match self.session {
            Some((SessionMode::RecoveryOnly, _)) => Err(refused(
                "recovery-only",
                "start the service again without --recovery-only",
            )),
            _ => Ok(()),
        }
    }

    /// The compiled definition for a run snapshot, shared by every flow.
    pub fn definition(&self, snapshot: &str) -> Result<Arc<Definition>> {
        self.definitions.get(snapshot)
    }

    /// The compiled definitions this store shares across flows.
    pub fn definitions(&self) -> &DefinitionCache {
        &self.definitions
    }

    /// The operational counters this store and every clone of it record.
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// Take the connections of the runtime file, each with the longest attempt
    /// for it. The metrics report on these. Without them a command with a long
    /// call never has enough time left in its attempt to be sent.
    #[must_use]
    pub fn with_connections(mut self, connections: &BTreeMap<String, ConnectionConfig>) -> Self {
        let facts = connections.iter().map(|(name, connection)| {
            let facts = ConnectionFacts {
                attempt_timeout: connection.attempt_timeout(),
                key_recognized_hours: connection.key_recognized_hours(),
            };
            (name.clone(), facts)
        });
        self.connections = Arc::new(facts.collect());
        self
    }

    /// Give a test's attempts the time that a stalled database can take. The
    /// usual attempt pays for its database work out of the same ten seconds.
    #[cfg(feature = "postgres-test")]
    #[must_use]
    pub fn with_attempt_timeouts(
        mut self,
        timeouts: impl Iterator<Item = (String, Duration)>,
    ) -> Self {
        let facts = timeouts.map(|(name, attempt_timeout)| {
            let facts = ConnectionFacts {
                attempt_timeout,
                key_recognized_hours: None,
            };
            (name, facts)
        });
        self.connections = Arc::new(facts.collect());
        self
    }

    /// Read the job columns, and add what the runtime file says about its
    /// connection. A connection that this runtime does not know gets the usual
    /// time.
    fn decode_job(&self, row: &Row, first: usize) -> std::result::Result<Job, DispatchError> {
        let mut job = decode(row, first)?;
        if let Some(facts) = job
            .connection
            .as_ref()
            .and_then(|name| self.connections.get(name))
        {
            job.attempt_timeout = facts.attempt_timeout;
        }
        Ok(job)
    }

    fn repeat_window(
        &self,
        snapshot: &RunSnapshot,
        definition: &Definition,
        step: &str,
    ) -> Option<RepeatWindow> {
        let Step::Call { call, .. } = definition.workflow.steps.get(step)? else {
            return None;
        };
        if snapshot.receipt_only(call.operation) {
            return None;
        }
        let hours = self
            .connections
            .get(&call.connection)
            .and_then(|facts| facts.key_recognized_hours);
        call.operation.repeat_window(hours)
    }

    /// Both a claim and a lapsed lease take their policy from the pinned
    /// operation. A connection can serve a review request and its withdrawal.
    fn dispatch_definition(
        &self,
        run: Uuid,
        step: &str,
        row: &Row,
        job: &mut Job,
    ) -> std::result::Result<Option<Arc<Definition>>, DispatchError> {
        let snapshot: RunSnapshot = self
            .open_value(run, "snapshot", "", &job.snapshot)
            .map_err(|_| DispatchError::Unavailable)?;
        let definition = self.definition(&snapshot).ok();
        job.repeat = definition
            .as_deref()
            .and_then(|d| self.repeat_window(&snapshot, d, step));
        if job.uncertain && job.repeat == Some(RepeatWindow::Product) {
            job.product_repeat_until = self.product_repeat_until(run, step, row)?;
        }
        Ok(definition)
    }

    /// The due and the running steps of each configured connection, in the
    /// order of their names. A step of any other connection is left out. Each
    /// state is read by itself, so that its own index answers and the finished
    /// steps are not read.
    pub(crate) async fn connection_load(
        &self,
        deadline: ScrapeDeadline,
    ) -> std::result::Result<Vec<ConnectionLoad>, String> {
        let mut client = self.client().await.map_err(|_| CLASS_POOL.to_owned())?;
        let tx = begin_sample(&mut client, deadline).await?;
        let rows = tx
            .query(
                &format!(
                    concat!(
                        "SELECT name.name, \
                           COALESCE(floor(extract(epoch FROM greatest( \
                              transaction_timestamp() - due.oldest, interval '0'))), 0)::bigint, \
                           COALESCE(running.steps, 0)::bigint \
                         FROM unnest($1::text[]) AS name(name) \
                         LEFT JOIN ( \
                           SELECT job.connection, min(job.next_attempt_at) AS oldest \
                           FROM {schema}.jobs job JOIN {schema}.runs run ON run.run_id=job.run_id \
                           WHERE job.state='pending' AND ",
                        claimable_run!(),
                        " GROUP BY job.connection) AS due ON due.connection=name.name \
                         LEFT JOIN ( \
                           SELECT connection, count(*) AS steps FROM {schema}.jobs \
                           WHERE state='leased' GROUP BY connection \
                         ) AS running ON running.connection=name.name \
                         ORDER BY name.name"
                    ),
                    schema = self.namespace
                ),
                &[&self.connections.keys().collect::<Vec<_>>()],
            )
            .await
            .map_err(|error| database_error_class(&error))?;
        tx.commit()
            .await
            .map_err(|error| database_error_class(&error))?;
        Ok(rows
            .iter()
            .map(|row| ConnectionLoad {
                connection: row.get(0),
                oldest_due_age_seconds: row.get(1),
                running_steps: row.get(2),
            })
            .collect())
    }

    /// The dispatch jobs waiting in each state work waits in, read in one
    /// read-only transaction that the server cancels when `deadline` passes.
    /// A failed read returns its error class alone: never query text, values
    /// or rows.
    pub async fn dispatch_depth(
        &self,
        deadline: ScrapeDeadline,
    ) -> std::result::Result<DispatchDepth, String> {
        let mut client = self.client().await.map_err(|_| CLASS_POOL.to_owned())?;
        let tx = begin_sample(&mut client, deadline).await?;
        let row = tx
            .query_one(
                &format!(
                    "SELECT \
                       (SELECT count(*) FROM {schema}.jobs WHERE state='pending'), \
                       (SELECT count(*) FROM {schema}.jobs WHERE state='leased'), \
                       (SELECT count(*) FROM {schema}.jobs WHERE state='unknown')",
                    schema = self.namespace
                ),
                &[],
            )
            .await
            .map_err(|error| database_error_class(&error))?;
        tx.commit()
            .await
            .map_err(|error| database_error_class(&error))?;
        Ok(DispatchDepth {
            pending: row.get(0),
            leased: row.get(1),
            unknown: row.get(2),
        })
    }

    /// Held and stuck work, counted over every row in one read-only
    /// statement. The attention count is the doctor report's `attention`
    /// state count, split by whether the run is held for a refused
    /// definition; unlike the doctor's run list it is never capped.
    pub async fn run_holds(
        &self,
        deadline: ScrapeDeadline,
    ) -> std::result::Result<RunHolds, String> {
        let mut client = self.client().await.map_err(|_| CLASS_POOL.to_owned())?;
        let tx = begin_sample(&mut client, deadline).await?;
        let row = tx
            .query_one(
                &format!(
                    concat!(
                        "SELECT \
                       count(*) FILTER (WHERE state='attention' \
                          AND hold_code IS DISTINCT FROM 'definition-refused'), \
                       count(*) FILTER (WHERE hold_code='definition-refused' \
                          AND state NOT IN ({ended})), \
                       count(*) FILTER (WHERE restore_review_required), \
                       (SELECT restore_hold FROM {schema}.control WHERE id), \
                       (SELECT admissions_hold FROM {schema}.control WHERE id), \
                       COALESCE((SELECT floor(extract(epoch FROM greatest( \
                          transaction_timestamp() - min(job.next_attempt_at), interval '0'))) \
                          FROM {schema}.jobs job JOIN {schema}.runs run \
                            ON run.run_id = job.run_id \
                          WHERE job.state='pending' AND ",
                        claimable_run!(),
                        "), 0)::bigint, \
                       (SELECT count(*) FROM {schema}.jobs \
                          WHERE state IN ('pending','leased') AND attempt > {attempts}) \
                     FROM {schema}.runs"
                    ),
                    schema = self.namespace,
                    ended = ENDED_STATES,
                    // Only a withdrawal is sent more often than any other call.
                    attempts = MAXIMUM_ATTEMPTS,
                ),
                &[],
            )
            .await
            .map_err(|error| database_error_class(&error))?;
        tx.commit()
            .await
            .map_err(|error| database_error_class(&error))?;
        // A missing control row reads as NULL: refuse it as a failed
        // sample instead of panicking.
        Ok(RunHolds {
            attention_other: row
                .try_get(0)
                .map_err(|error| database_error_class(&error))?,
            attention_definition_refused: row
                .try_get(1)
                .map_err(|error| database_error_class(&error))?,
            restore_review_required: row
                .try_get(2)
                .map_err(|error| database_error_class(&error))?,
            restore_hold: row
                .try_get(3)
                .map_err(|error| database_error_class(&error))?,
            admissions_hold: row
                .try_get(4)
                .map_err(|error| database_error_class(&error))?,
            oldest_due_age_seconds: row
                .try_get(5)
                .map_err(|error| database_error_class(&error))?,
            withdrawals_unconfirmed: row
                .try_get(6)
                .map_err(|error| database_error_class(&error))?,
        })
    }

    /// The operational log of runs that need a person, shared by every clone.
    pub(crate) fn stops(&self) -> &Arc<StopLog> {
        &self.stops
    }

    /// The run this transaction left in `attention` or `failed`, as its line
    /// in the service log names it. Write the line only after the commit.
    async fn stopped_run(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        state: &'static str,
    ) -> std::result::Result<Option<StoppedRun>, DispatchError> {
        if !matches!(state, "attention" | "failed") {
            return Ok(None);
        }
        let row = tx
            .query_one(
                &format!(
                    "SELECT workflow_id,step,failure_code FROM {}.runs WHERE run_id=$1",
                    self.namespace
                ),
                &[&run],
            )
            .await?;
        let code: Option<String> = row.get(2);
        Ok(Some(StoppedRun {
            run,
            workflow: row.get(0),
            step: row.get(1),
            state,
            code: code.unwrap_or_else(|| "none".to_owned()),
        }))
    }

    /// Make `step` runnable, due at `due` or at once, with what the claim needs
    /// to know about it: whether it only decides, its workflow, and the
    /// connection it calls. The answer is the time at which it is due.
    async fn enqueue_step(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        definition: &Definition,
        step: &str,
        due: Option<SystemTime>,
    ) -> std::result::Result<Option<DateTime<Utc>>, DispatchError> {
        let key = JobKey::new(run, step).map_err(|_| DispatchError::Unavailable)?;
        enqueue(tx, &self.table, &key, due).await?;
        let pure = matches!(
            definition.workflow.steps.get(step),
            Some(Step::Choose { .. } | Step::Finish { .. })
        );
        let row = tx
            .query_one(
                &format!(
                    "UPDATE {}.jobs SET pure=$3,workflow_id=$4,connection=$5,pausable=$6 WHERE run_id=$1 AND step=$2 RETURNING next_attempt_at",
                    self.namespace
                ),
                &[
                    &run,
                    &step,
                    &pure,
                    &definition.workflow.id,
                    &definition.workflow.connection_of(step).unwrap_or_default(),
                    &definition.workflow.pausable(step).map(Asks::as_str),
                ],
            )
            .await?;
        Ok(row.get(0))
    }

    /// Remember the state a dispatch transaction wrote for a job, to be
    /// counted and logged once Dispatch reports the commit.
    async fn settle_later(
        &self,
        tx: &Transaction<'_>,
        (run, step, lease): (Uuid, &str, Option<Uuid>),
        state: &'static str,
        untold: Vec<StoppedRun>,
    ) -> std::result::Result<(), DispatchError> {
        let written = Settling {
            outcome: RunOutcome::from_state(state),
            stopped: self.stopped_run(tx, run, state).await?,
            untold,
        };
        self.settling
            .lock()
            .expect("the settling map is never held across a panic")
            .insert((run, step.to_owned(), lease), written);
        Ok(())
    }

    /// Count and log what a job's transaction wrote when it committed, and
    /// forget it either way.
    fn settle(&self, run: Uuid, step: &str, lease: Option<Uuid>, committed: bool) {
        let written = self
            .settling
            .lock()
            .expect("the settling map is never held across a panic")
            .remove(&(run, step.to_owned(), lease));
        let Some(written) = written.filter(|_| committed) else {
            return;
        };
        if let Some(outcome) = written.outcome {
            self.metrics.record_run_finished(outcome);
        }
        for line in written.stopped.iter().chain(&written.untold) {
            self.stops.write(line);
        }
    }

    /// Runs of one flow that could still act or still need review.
    pub(crate) async fn live_runs(
        &self,
        client: &impl tokio_postgres::GenericClient,
        flow: &str,
    ) -> Result<i64> {
        Ok(client
            .query_one(
                &format!(
                    "SELECT count(*) FROM {}.runs r WHERE r.workflow_id=$1 AND r.payload_erased_at IS NULL AND ({})",
                    self.namespace,
                    self.live_runs_predicate()
                ),
                &[&flow],
            )
            .await
            .map_err(unavailable)?
            .get(0))
    }

    /// A session from the pool, resolving names in this store's namespace.
    /// An idle session that no longer answers is replaced, not handed out.
    pub(crate) async fn client(&self) -> std::result::Result<PooledClient, DispatchError> {
        self.pool
            .get()
            .await
            .map(PooledClient)
            .map_err(|_| DispatchError::Unavailable)
    }

    #[cfg(feature = "postgres-test")]
    pub async fn migrate(&self) -> Result<()> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.initialize_in(&tx).await?;
        tx.commit().await.map_err(unavailable)
    }

    /// Only an absent namespace is available for installation.
    pub(crate) async fn namespace_exists(
        &self,
        client: &impl tokio_postgres::GenericClient,
    ) -> Result<bool> {
        let marker = client
            .query_opt(
                "SELECT obj_description(oid,'pg_namespace') FROM pg_namespace WHERE nspname=$1",
                &[&self.namespace],
            )
            .await
            .map_err(unavailable)?;
        match marker {
            Some(row) if row.get::<_, Option<String>>(0).as_deref() == Some(NAMESPACE_MARKER) => {
                Ok(true)
            }
            Some(_) => Err(refused(
                "namespace-occupied",
                "choose an unused Coordinator namespace; existing data was not changed",
            )),
            None => Ok(false),
        }
    }

    pub(crate) async fn initialize_in(&self, tx: &Transaction<'_>) -> Result<()> {
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtext($1))",
            &[&self.namespace],
        )
        .await
        .map_err(unavailable)?;
        tx.batch_execute(registry_platform_postgres::migration_lock_timeout_sql())
            .await
            .map_err(unavailable)?;
        if !self.namespace_exists(tx).await? {
            self.create_schema(tx).await?;
        }
        // Activation, admission and replay all take this guard before control.
        tx.query_one(
            &format!(
                "SELECT id FROM {}.admission_lock WHERE id FOR UPDATE",
                self.namespace
            ),
            &[],
        )
        .await
        .map_err(unavailable)?;
        let custody=tx.query_one(&format!("SELECT database_id,admission_key_commitment,state_key_commitments,schema_version FROM {}.control WHERE id FOR UPDATE",self.namespace),&[]).await.map_err(unavailable)?;
        self.verify_registered_custody(
            &custody.get::<_, String>(0),
            &custody.get::<_, String>(1),
            &custody.get::<_, Value>(2),
            true,
        )?;
        if custody.get::<_, i32>(3) != SCHEMA_VERSION {
            return Err(refused("schema-version", "this layout is unsupported")
                .suggest(crate::deployment::UNSUPPORTED_LAYOUT));
        }
        tx.execute(
            &format!(
                "UPDATE {}.control SET state_key_commitments=state_key_commitments || $1 WHERE id",
                self.namespace
            ),
            &[&self
                .security
                .keys
                .custody_markers(&self.security.database_id)],
        )
        .await
        .map_err(unavailable)?;
        self.verify_transaction(tx).await.map_err(unavailable)?;
        Ok(())
    }

    /// Create all protected tables before recording the custody of this installation.
    async fn create_schema(&self, tx: &Transaction<'_>) -> Result<()> {
        for sql in schema_statements(&self.namespace)? {
            tx.batch_execute(&sql).await.map_err(unavailable)?;
        }
        tx.execute(&format!("INSERT INTO {}.control(id,database_id,schema_version,admission_key_commitment,state_key_commitments) VALUES(true,$1,$2,$3,$4)",self.namespace), &[&self.security.database_id,&SCHEMA_VERSION,&self.admission_key_marker(),&self.security.keys.custody_markers(&self.security.database_id)]).await.map_err(unavailable)?;
        Ok(())
    }

    fn seal<T: Serialize>(&self, run: Uuid, purpose: &str, step: &str, value: &T) -> Result<Value> {
        self.security.keys.seal(
            &self.security.database_id,
            &run.to_string(),
            purpose,
            step,
            value,
        )
    }
    fn open_value<T: serde::de::DeserializeOwned>(
        &self,
        run: Uuid,
        purpose: &str,
        step: &str,
        value: &Value,
    ) -> Result<T> {
        self.security.keys.open(
            &self.security.database_id,
            &run.to_string(),
            purpose,
            step,
            value,
        )
    }
    pub(crate) fn payload(&self, run: Uuid, step: &str, job: &Job) -> Result<Payload> {
        let StoredOutputs {
            outputs,
            review_ids,
            review_history,
        } = self.open_value(run, "outputs", "", &job.outputs)?;
        Ok(Payload {
            snapshot: self.open_value(run, "snapshot", "", &job.snapshot)?,
            input: self.open_value(run, "input", "", &job.input)?,
            outputs,
            review_ids,
            review_history,
            command: job
                .command
                .as_ref()
                .map(|value| self.open_value(run, "command", step, value))
                .transpose()?,
        })
    }
    /// Compare this runtime file's custody with the custody apply registered
    /// in the control row. `allow_new` admits an active state key version that
    /// apply is about to register. A refusal names the fix, never a key or its
    /// commitment.
    pub(crate) fn verify_registered_custody(
        &self,
        database_id: &str,
        admission_key_commitment: &str,
        state_key_commitments: &Value,
        allow_new: bool,
    ) -> Result<()> {
        if database_id != self.security.database_id
            || admission_key_commitment != self.admission_key_marker()
        {
            return Err(refused(
                "state-key-custody",
                "the runtime file names another database identity or admission key than this database registered",
            )
            .suggest("restore the original deployment.databaseId and deployment.admissionKeyRef key from deployment custody"));
        }
        self.security.keys.verify_custody(
            &self.security.database_id,
            state_key_commitments,
            allow_new,
        )
    }
    /// The configured state key versions the control row's custody does not
    /// hold, split into those apply would register and those it refuses.
    /// `None` when that custody is not a commitment map.
    pub(crate) fn unregistered_state_key_versions(
        &self,
        state_key_commitments: &Value,
    ) -> Option<crate::protected_state::UnregisteredVersions> {
        self.security
            .keys
            .unregistered_versions(&self.security.database_id, state_key_commitments)
    }
    fn admission_key_marker(&self) -> &str {
        &self.admission_key_marker
    }
    pub(crate) fn security(&self) -> &StoreSecurity {
        &self.security
    }
    pub(crate) fn command_key(&self, start_identity: &str, step: &str) -> String {
        self.security.keys.commitment(
            "command",
            &[
                self.security.database_id.as_bytes(),
                start_identity.as_bytes(),
                step.as_bytes(),
            ],
        )
    }

    /// The correlation key of a review wait: a keyed hash of the connection
    /// and the producer's request identifier. A completion authenticated for
    /// one connection can only find waits on that connection.
    fn wait_key(&self, connection: &str, request: Uuid) -> String {
        self.security.keys.commitment(
            "review-wait",
            &[
                self.security.database_id.as_bytes(),
                connection.as_bytes(),
                request.as_bytes(),
            ],
        )
    }

    /// The keyed commitment every wait on one BReg Proposal shares. It leaves
    /// out the connection, so the run list can find those waits from the
    /// Proposal id alone.
    fn proposal_wait_key(&self, proposal: Uuid) -> String {
        self.security.keys.commitment(
            "proposal-wait",
            &[self.security.database_id.as_bytes(), proposal.as_bytes()],
        )
    }

    /// Hash the protected accepted binding. Only Casework exposes a public
    /// signal protocol, whose authenticated locator uses the same keyed hash.
    fn completion_wait_key(
        &self,
        definition: &Definition,
        completion: &crate::definition::CompletionReference,
        outputs: &BTreeMap<String, Value>,
    ) -> Option<String> {
        let Some(Step::Call { call, .. }) = definition.workflow.steps.get(&completion.step) else {
            return None;
        };
        let accepted = outputs.get(&completion.step)?;
        let contract = definition.completion(completion).ok()?;
        if matches!(
            contract.kind,
            crate::definition::CompletionKind::CaseworkResult {}
        ) {
            let accepted: registry_review_protocol::ReviewRequestAccepted =
                serde_json::from_value(accepted.clone()).ok()?;
            return (!accepted.request_id.is_nil())
                .then(|| self.wait_key(&call.connection, accepted.request_id));
        }
        if matches!(
            contract.kind,
            crate::definition::CompletionKind::BregProposal {}
        ) {
            // Every wait that follows one Proposal shares its key, so a
            // later wake for that Proposal reaches each of them.
            let proposal = accepted.get("proposalId")?.as_str()?;
            return Some(self.proposal_wait_key(Uuid::parse_str(proposal).ok()?));
        }
        let bytes = registry_platform_canonical_json::canonicalize_json(accepted).ok()?;
        Some(self.security.keys.commitment(
            "completion-wait",
            &[
                self.security.database_id.as_bytes(),
                call.connection.as_bytes(),
                contract.revision.as_bytes(),
                &bytes,
            ],
        ))
    }

    pub async fn admit(
        &self,
        definition: &Definition,
        input: Value,
        producer: &str,
        key: &str,
        binding_digest: &str,
    ) -> Result<Uuid> {
        self.admit_bound(
            definition,
            input,
            producer,
            None,
            key,
            binding_digest,
            None,
            &definition.digest,
            None,
        )
        .await
    }

    fn admission_identity(
        keys: &StateKeys,
        database_id: &str,
        workflow: &str,
        producer: &str,
        key: &str,
        input: &Value,
        pair: Option<&ActingForPair>,
    ) -> Result<(String, String)> {
        if producer.is_empty() || key.is_empty() || producer.len() > 256 || key.len() > 256 {
            return Err(refused(
                "admission-invalid",
                "producer and idempotency key must be bounded nonempty values",
            ));
        }
        crate::functions::check_value(input).map_err(|_| {
            refused(
                "input-invalid",
                "input must fit the documented structured value bounds",
            )
        })?;
        let input_bytes = zeroize::Zeroizing::new(
            registry_platform_canonical_json::canonicalize_json(input).map_err(|_| {
                refused(
                    "input-invalid",
                    "input must have an unambiguous canonical JSON representation",
                )
            })?,
        );
        let identity = keys.commitment(
            "start",
            &[
                database_id.as_bytes(),
                producer.as_bytes(),
                workflow.as_bytes(),
                key.as_bytes(),
            ],
        );
        // A changed pair must conflict at the same spent key. Keep the
        // original input commitment byte-for-byte for starts without a pair.
        let input_digest = match pair {
            None => keys.commitment("input", &[identity.as_bytes(), &input_bytes]),
            Some(pair) => {
                let pair_bytes = zeroize::Zeroizing::new(
                    registry_platform_canonical_json::canonicalize_json(&serde_json::json!(pair))
                        .map_err(|_| refused("admission-invalid", "invalid acting-for pair"))?,
                );
                keys.commitment(
                    "input-acting-for",
                    &[identity.as_bytes(), &input_bytes, &pair_bytes],
                )
            }
        };
        Ok((identity, input_digest))
    }

    async fn lock_admission(&self, tx: &Transaction<'_>) -> Result<()> {
        tx.batch_execute(&format!(
            "SET LOCAL lock_timeout = '{ADMISSION_LOCK_TIMEOUT}'"
        ))
        .await
        .map_err(unavailable)?;
        self.verify_transaction(tx).await.map_err(unavailable)?;
        tx.query_one(
            &format!(
                "SELECT id FROM {}.admission_lock WHERE id FOR UPDATE",
                self.namespace
            ),
            &[],
        )
        .await
        .map_err(unavailable)?;
        let held: bool = tx
            .query_one(
                &format!(
                    "SELECT admissions_hold FROM {}.control WHERE id FOR SHARE",
                    self.namespace
                ),
                &[],
            )
            .await
            .map_err(unavailable)?
            .get(0);
        if held {
            return Err(admissions_held());
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Admission binds caller identity, command, runtime and expected revision independently"
    )]
    async fn admit_bound(
        &self,
        definition: &Definition,
        input: Value,
        producer: &str,
        pair: Option<&ActingForPair>,
        key: &str,
        binding_digest: &str,
        runtime: Option<&crate::runtime::RuntimeConfig>,
        expected_revision: &str,
        event: Option<(&str, &crate::event_trigger::EventTrigger)>,
    ) -> Result<Uuid> {
        self.admit_bound_status(
            definition,
            input,
            producer,
            pair,
            key,
            binding_digest,
            runtime,
            expected_revision,
            event,
        )
        .await
        .map(|(run, _)| run)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Admission binds caller identity, command, runtime and expected revision independently"
    )]
    async fn admit_bound_status(
        &self,
        definition: &Definition,
        input: Value,
        producer: &str,
        pair: Option<&ActingForPair>,
        key: &str,
        binding_digest: &str,
        runtime: Option<&crate::runtime::RuntimeConfig>,
        expected_revision: &str,
        event: Option<(&str, &crate::event_trigger::EventTrigger)>,
    ) -> Result<(Uuid, Option<RunStatus>)> {
        let checked = self
            .check_unknown_start(
                definition,
                &input,
                producer,
                pair,
                key,
                expected_revision,
                event.map(|(_, trigger)| trigger),
            )
            .await?;
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.lock_admission(&tx).await?;
        let now: DateTime<Utc> = tx
            .query_one("SELECT transaction_timestamp()", &[])
            .await
            .map_err(unavailable)?
            .get(0);
        let (run, fresh_status) = self
            .admit_bound_locked(
                &tx,
                definition,
                &input,
                producer,
                pair,
                key,
                binding_digest,
                runtime,
                expected_revision,
                event.map(|(binding, _)| binding),
                checked,
                now,
            )
            .await?;
        if fresh_status.is_some() {
            let cause = match event {
                Some(_) => history::cause::EVENT,
                None => history::cause::REQUEST,
            };
            self.note_start(&tx, run, &definition.workflow.start, cause)
                .await?;
        }
        tx.commit().await.map_err(unavailable)?;
        if fresh_status.is_some() {
            self.metrics.record_run_admitted();
        }
        Ok((run, fresh_status))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "The common admission transaction binds caller, command, runtime, revision, trigger and database time independently"
    )]
    async fn admit_bound_locked(
        &self,
        tx: &Transaction<'_>,
        definition: &Definition,
        input: &Value,
        producer: &str,
        pair: Option<&ActingForPair>,
        key: &str,
        binding_digest: &str,
        runtime: Option<&crate::runtime::RuntimeConfig>,
        expected_revision: &str,
        event_binding: Option<&str>,
        checked: Option<Result<CheckedStart>>,
        now: DateTime<Utc>,
    ) -> Result<(Uuid, Option<RunStatus>)> {
        if binding_digest.is_empty() || binding_digest.len() > 256 {
            return Err(refused(
                "admission-invalid",
                "producer, idempotency key and binding digest must be bounded nonempty values",
            ));
        }
        ActingForPair::validate_admission(&definition.workflow, pair)?;
        let (identity, input_digest) = Self::admission_identity(
            &self.security.keys,
            &self.security.database_id,
            &definition.workflow.id,
            producer,
            key,
            input,
            pair,
        )?;
        let event_binding = event_binding.map(|binding| {
            self.security
                .keys
                .commitment("event", &[identity.as_bytes(), binding.as_bytes()])
        });
        let snapshot = definition.snapshot()?;
        if let Some(row) = tx
            .query_opt(
                &format!(
                    "SELECT run_id,input_digest,definition_digest,event_binding FROM {}.runs WHERE start_identity=$1",
                    self.namespace
                ),
                &[&identity],
            )
            .await
            .map_err(unavailable)?
        {
            if (event_binding.is_none() && row.get::<_, String>(1) != input_digest)
                || row.get::<_, Option<String>>(3).as_deref() != event_binding.as_deref()
                || (event_binding.is_none() && row.get::<_, String>(2) != expected_revision)
            {
                return Err(refused(
                    "start-conflict",
                    "this producer, workflow and idempotency key already names different admitted work",
                ));
            }
            return Ok((row.get(0), None));
        }
        if expected_revision != definition.digest {
            return Err(refused("workflow-revision-mismatch", "the expected Workflow revision is not active; discover the active contract before starting new work"));
        }
        let run = Uuid::new_v4();
        if let Some(runtime) = runtime {
            self.check_live_bindings_with_known(tx, runtime, Some(definition))
                .await?;
        }
        // A case is never removed, so a key that was known before the lock was
        // found again above.
        let checked = checked.ok_or_else(|| unavailable("the input was not checked"))??;
        self.require_unheld(tx).await?;
        let deadline = definition.deadline_at(now)?;
        let service_deadline = definition.service_deadline_at(now)?;
        let sealed_input = self.seal(run, "input", "", checked.input())?;
        let reference = self.case_reference_of(run, &definition.workflow, checked.input())?;
        let due = match (checked.initial_due(now)?, service_deadline) {
            (Some(due), Some(service_deadline)) => Some(due.min(service_deadline)),
            (due, _) => due,
        };
        let sealed_snapshot = self.seal(run, "snapshot", "", &RunSnapshot::new(snapshot, pair))?;
        let sealed_outputs = self.seal(run, "outputs", "", &StoredOutputs::default())?;
        let stop_office = definition
            .workflow
            .deadline_follow_up
            .as_ref()
            .map(|work| self.office_key(&work.office));
        tx.execute(&format!("INSERT INTO {}.runs (run_id,start_identity,input_digest,workflow_id,workflow_version,definition_digest,snapshot,input,binding_digest,step,admitted_at,deadline_at,service_deadline_at,outputs,owner_hash,event_binding,stop_office,case_reference,case_reference_key) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)", self.namespace), &[&run, &identity, &input_digest, &definition.workflow.id, &definition.workflow.version, &definition.digest, &sealed_snapshot, &sealed_input, &binding_digest, &definition.workflow.start, &now, &deadline, &service_deadline, &sealed_outputs, &producer,&event_binding,&stop_office,&reference.sealed,&reference.key]).await.map_err(unavailable)?;
        let next_due_at = self
            .enqueue_step(
                tx,
                run,
                definition,
                &definition.workflow.start,
                due.map(SystemTime::from),
            )
            .await
            .map_err(unavailable)?;
        let status =
            admitted_run_status(run, definition, binding_digest, now, deadline, next_due_at);
        Ok((run, Some(status)))
    }

    /// Delete the cursor of every trigger not in `active` (Workflow id and
    /// trigger id pairs), so a trigger added back later starts from its first
    /// check instead of resuming a cursor that is months old. The delete runs
    /// under the admission fence, so a held or moved deployment retires
    /// nothing. A call with no stale cursor returns zero without taking the
    /// fence. Returns the number of cursors removed.
    pub async fn retire_calendar_cursors(&self, active: &[(String, String)]) -> Result<u64> {
        let (workflows, triggers): (Vec<&str>, Vec<&str>) = active
            .iter()
            .map(|(workflow, trigger)| (workflow.as_str(), trigger.as_str()))
            .unzip();
        let mut client = self.client().await.map_err(unavailable)?;
        let stale = format!(
            "FROM {}.calendar_cursors c WHERE NOT EXISTS (SELECT 1 FROM unnest($1::text[],$2::text[]) a(workflow_id,trigger_id) WHERE a.workflow_id=c.workflow_id AND a.trigger_id=c.trigger_id)",
            self.namespace
        );
        // The common sweep has nothing to retire; it reads without the
        // admission lock so it neither waits on admissions nor is refused by a hold.
        let any_stale: bool = client
            .query_one(
                &format!("SELECT EXISTS (SELECT 1 {stale})"),
                &[&workflows, &triggers],
            )
            .await
            .map_err(unavailable)?
            .get(0);
        if !any_stale {
            return Ok(0);
        }
        let tx = client.transaction().await.map_err(unavailable)?;
        self.lock_admission(&tx).await?;
        self.require_unheld(&tx).await?;
        let removed = tx
            .execute(&format!("DELETE {stale}"), &[&workflows, &triggers])
            .await
            .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        Ok(removed)
    }

    /// Check one calendar trigger and admit at most its latest due occurrence.
    /// PostgreSQL is the clock and the replica fence: the check probes the
    /// trigger's durable cursor with `SKIP LOCKED`, so a cursor another
    /// replica is checking is left to it rather than waited on. A fresh
    /// trigger starts at its first observed database time, never by replaying
    /// the institution's unbounded past; a trigger that left the served set
    /// and returns is fresh again (see `retire_calendar_cursors`). A new Workflow revision keeps the
    /// cursor while the trigger's cron and time zone are unchanged; a changed
    /// schedule moves the cursor to the check's time and counts the previous
    /// schedule's due occurrences it does not run. An admission or reschedule
    /// releases the probe before writing durable audit and then acquires
    /// `admission_lock` before locking the cursor row, matching
    /// `retire_calendar_cursors` so the two paths cannot deadlock.
    pub async fn admit_calendar_due(
        &self,
        definition: &Definition,
        trigger_id: &str,
        runtime: &crate::runtime::RuntimeConfig,
    ) -> Result<CalendarCheck> {
        enum ProbeOutcome {
            Idle,
            Seed,
            Reschedule,
            Admit,
        }

        let schedule = definition
            .workflow
            .calendar_triggers
            .get(trigger_id)
            .ok_or_else(|| {
                refused(
                    "calendar-invalid",
                    "calendar trigger is not in the checked Workflow definition",
                )
            })?
            .schedule()
            .map_err(calendar_refused)?;
        let cron = schedule.expression();
        let timezone = schedule.timezone();
        let binding_digest = runtime.binding_digest_for(&definition.workflow)?;
        let producer = self.security.keys.commitment(
            "calendar-owner",
            &[
                self.security.database_id.as_bytes(),
                definition.workflow.id.as_bytes(),
                trigger_id.as_bytes(),
            ],
        );
        let outcome = {
            let mut client = self.client().await.map_err(unavailable)?;
            let tx = client.transaction().await.map_err(unavailable)?;
            let now: DateTime<Utc> = tx
                .query_one("SELECT transaction_timestamp()", &[])
                .await
                .map_err(unavailable)?
                .get(0);
            let cursor = tx
                .query_opt(
                    &format!(
                        "SELECT schedule_cron,schedule_timezone,cursor_at FROM {}.calendar_cursors WHERE workflow_id=$1 AND trigger_id=$2 FOR UPDATE SKIP LOCKED",
                        self.namespace
                    ),
                    &[&definition.workflow.id, &trigger_id],
                )
                .await
                .map_err(unavailable)?;
            let outcome = match cursor {
                None => {
                    let exists: bool = tx
                        .query_one(
                            &format!(
                                "SELECT EXISTS(SELECT 1 FROM {}.calendar_cursors WHERE workflow_id=$1 AND trigger_id=$2)",
                                self.namespace
                            ),
                            &[&definition.workflow.id, &trigger_id],
                        )
                        .await
                        .map_err(unavailable)?
                        .get(0);
                    // An existing cursor the lock skipped is another replica's check.
                    if exists {
                        ProbeOutcome::Idle
                    } else {
                        ProbeOutcome::Seed
                    }
                }
                Some(cursor) => {
                    let previous_cron: String = cursor.get(0);
                    let previous_timezone: String = cursor.get(1);
                    let cursor_at: DateTime<Utc> = cursor.get(2);
                    if previous_cron != cron || previous_timezone != timezone {
                        let previous = CalendarSchedule::parse(&previous_cron, &previous_timezone)
                            .map_err(calendar_refused)?;
                        let dropped = previous
                            .latest_since(cursor_at, now)
                            .map_err(calendar_refused)?;
                        let skipped = dropped
                            .skipped
                            .checked_add(u64::from(dropped.latest.is_some()))
                            .ok_or_else(|| calendar_refused(CalendarTriggerError::Overflow))?;
                        let _ = calendar_count(skipped)?;
                        self.require_calendar_unheld(&tx).await?;
                        ProbeOutcome::Reschedule
                    } else {
                        let catch_up = schedule
                            .latest_since(cursor_at, now)
                            .map_err(calendar_refused)?;
                        if catch_up.latest.is_none() {
                            ProbeOutcome::Idle
                        } else {
                            let _ = calendar_count(catch_up.skipped)?;
                            self.require_calendar_unheld(&tx).await?;
                            ProbeOutcome::Admit
                        }
                    }
                }
            };
            // Always release the cursor row lock before audit or taking
            // `admission_lock`, so no transaction holds a cursor lock while
            // waiting on `admission_lock`.
            tx.rollback().await.map_err(unavailable)?;
            outcome
        };

        match outcome {
            ProbeOutcome::Idle => Ok(CalendarCheck::Idle),
            ProbeOutcome::Seed => {
                let mut client = self.client().await.map_err(unavailable)?;
                let tx = client.transaction().await.map_err(unavailable)?;
                self.lock_admission(&tx).await?;
                self.require_unheld(&tx).await?;
                let now: DateTime<Utc> = tx
                    .query_one("SELECT transaction_timestamp()", &[])
                    .await
                    .map_err(unavailable)?
                    .get(0);
                tx.execute(
                    &format!(
                        "INSERT INTO {}.calendar_cursors (workflow_id,trigger_id,workflow_revision,schedule_cron,schedule_timezone,cursor_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
                        self.namespace
                    ),
                    &[
                        &definition.workflow.id,
                        &trigger_id,
                        &definition.digest,
                        &cron,
                        &timezone,
                        &now,
                    ],
                )
                .await
                .map_err(unavailable)?;
                tx.commit().await.map_err(unavailable)?;
                Ok(CalendarCheck::Idle)
            }
            ProbeOutcome::Reschedule => {
                let request = self
                    .begin_calendar_audit("calendar-reschedule", definition, trigger_id)
                    .await?;
                let rescheduled: Result<Option<u64>> = async {
                    let mut client = self.client().await.map_err(unavailable)?;
                    let tx = client.transaction().await.map_err(unavailable)?;
                    self.lock_admission(&tx).await?;
                    self.require_unheld(&tx).await?;
                    let now: DateTime<Utc> = tx
                        .query_one("SELECT transaction_timestamp()", &[])
                        .await
                        .map_err(unavailable)?
                        .get(0);
                    let Some(cursor) = tx
                        .query_opt(
                            &format!(
                                "SELECT schedule_cron,schedule_timezone,cursor_at FROM {}.calendar_cursors WHERE workflow_id=$1 AND trigger_id=$2 FOR UPDATE SKIP LOCKED",
                                self.namespace
                            ),
                            &[&definition.workflow.id, &trigger_id],
                        )
                        .await
                        .map_err(unavailable)?
                    else {
                        tx.rollback().await.map_err(unavailable)?;
                        return Ok(None);
                    };
                    let previous_cron: String = cursor.get(0);
                    let previous_timezone: String = cursor.get(1);
                    let cursor_at: DateTime<Utc> = cursor.get(2);
                    if previous_cron == cron && previous_timezone == timezone {
                        tx.rollback().await.map_err(unavailable)?;
                        return Ok(None);
                    }
                    let previous = CalendarSchedule::parse(&previous_cron, &previous_timezone)
                        .map_err(calendar_refused)?;
                    let dropped = previous
                        .latest_since(cursor_at, now)
                        .map_err(calendar_refused)?;
                    let skipped = dropped
                        .skipped
                        .checked_add(u64::from(dropped.latest.is_some()))
                        .ok_or_else(|| calendar_refused(CalendarTriggerError::Overflow))?;
                    let durable_skipped = calendar_count(skipped)?;
                    tx.execute(
                        &format!(
                            "UPDATE {}.calendar_cursors SET workflow_revision=$3,schedule_cron=$4,schedule_timezone=$5,cursor_at=GREATEST(cursor_at,$6),skipped_count=skipped_count+$7 WHERE workflow_id=$1 AND trigger_id=$2",
                            self.namespace
                        ),
                        &[
                            &definition.workflow.id,
                            &trigger_id,
                            &definition.digest,
                            &cron,
                            &timezone,
                            &now,
                            &durable_skipped,
                        ],
                    )
                    .await
                    .map_err(unavailable)?;
                    tx.commit().await.map_err(unavailable)?;
                    Ok(Some(skipped))
                }
                .await;
                Self::finish_calendar_audit(
                    request,
                    "calendar-reschedule",
                    &rescheduled,
                    |skipped| {
                        serde_json::json!({"action":"calendar-reschedule","outcome":"accepted","skipped":skipped})
                    },
                )
                .await?;
                match rescheduled? {
                    Some(skipped) => Ok(CalendarCheck::Rescheduled { skipped }),
                    None => Ok(CalendarCheck::Idle),
                }
            }
            ProbeOutcome::Admit => {
                let request = self
                    .begin_calendar_audit("calendar-admit", definition, trigger_id)
                    .await?;
                let admitted: Result<Option<(CalendarAdmission, bool)>> = async {
                    let mut client = self.client().await.map_err(unavailable)?;
                    let tx = client.transaction().await.map_err(unavailable)?;
                    self.lock_admission(&tx).await?;
                    self.require_unheld(&tx).await?;
                    let now: DateTime<Utc> = tx
                        .query_one("SELECT transaction_timestamp()", &[])
                        .await
                        .map_err(unavailable)?
                        .get(0);
                    let Some(cursor) = tx
                        .query_opt(
                            &format!(
                                "SELECT schedule_cron,schedule_timezone,cursor_at FROM {}.calendar_cursors WHERE workflow_id=$1 AND trigger_id=$2 FOR UPDATE SKIP LOCKED",
                                self.namespace
                            ),
                            &[&definition.workflow.id, &trigger_id],
                        )
                        .await
                        .map_err(unavailable)?
                    else {
                        tx.rollback().await.map_err(unavailable)?;
                        return Ok(None);
                    };
                    let previous_cron: String = cursor.get(0);
                    let previous_timezone: String = cursor.get(1);
                    let cursor_at: DateTime<Utc> = cursor.get(2);
                    if previous_cron != cron || previous_timezone != timezone {
                        tx.rollback().await.map_err(unavailable)?;
                        return Ok(None);
                    }
                    let catch_up = schedule
                        .latest_since(cursor_at, now)
                        .map_err(calendar_refused)?;
                    let Some(occurrence) = catch_up.latest else {
                        tx.rollback().await.map_err(unavailable)?;
                        return Ok(None);
                    };
                    let durable_skipped = calendar_count(catch_up.skipped)?;
                    let scheduled_at = occurrence.scheduled_at;
                    let key = scheduled_at.to_rfc3339();
                    // The clock names this input, so its check stays here.
                    let input = occurrence.input();
                    let checked = CheckedStart::check(definition, &input, None);
                    let (run_id, fresh_status) = self
                        .admit_bound_locked(
                            &tx,
                            definition,
                            &input,
                            &producer,
                            None,
                            &key,
                            &binding_digest,
                            Some(runtime),
                            &definition.digest,
                            None,
                            Some(checked),
                            now,
                        )
                        .await?;
                    tx.execute(
                        &format!(
                            "UPDATE {}.calendar_cursors SET workflow_revision=$3,cursor_at=$4,skipped_count=skipped_count+$5 WHERE workflow_id=$1 AND trigger_id=$2",
                            self.namespace
                        ),
                        &[
                            &definition.workflow.id,
                            &trigger_id,
                            &definition.digest,
                            &now,
                            &durable_skipped,
                        ],
                    )
                    .await
                    .map_err(unavailable)?;
                    if fresh_status.is_some() {
                        self.note_start(
                            &tx,
                            run_id,
                            &definition.workflow.start,
                            history::cause::CALENDAR,
                        )
                        .await?;
                    }
                    tx.commit().await.map_err(unavailable)?;
                    Ok(Some((
                        CalendarAdmission {
                            run_id,
                            scheduled_at,
                            skipped: catch_up.skipped,
                        },
                        fresh_status.is_some(),
                    )))
                }
                .await;
                if let Ok(Some((_, true))) = admitted {
                    self.metrics.record_run_admitted();
                }
                Self::finish_calendar_audit(
                    request,
                    "calendar-admit",
                    &admitted,
                    |(admission, _)| {
                        serde_json::json!({
                            "action":"calendar-admit",
                            "outcome":"accepted",
                            "runRef":self.reference("run-v1",&admission.run_id.to_string()),
                            "skipped":admission.skipped
                        })
                    },
                )
                .await?;
                match admitted? {
                    Some((admission, _)) => Ok(CalendarCheck::Admitted(admission)),
                    None => Ok(CalendarCheck::Idle),
                }
            }
        }
    }

    async fn require_unheld(&self, tx: &Transaction<'_>) -> Result<()> {
        let row = tx
            .query_one(
                &format!(
                    "SELECT restore_hold,active_flows_digest,active_settings FROM {}.control WHERE id FOR SHARE",
                    self.namespace
                ),
                &[],
            )
            .await
            .map_err(unavailable)?;
        let held: bool = row.get(0);
        if self
            .flows_digest
            .as_ref()
            .is_some_and(|expected| row.get::<_, Option<String>>(1).as_ref() != Some(expected))
        {
            return Err(refused(
                "activation-changed",
                "restart the service with the currently activated packages",
            ));
        }
        if !self.settings_applied(row.get(2)) {
            return Err(settings_not_applied());
        }
        if held {
            return Err(restore_held());
        }
        Ok(())
    }

    /// Refuse a held or moved deployment before a calendar check writes its
    /// audit record, so a hold does not add a record every sweep. The read
    /// takes no lock: the admission fence checks the same state again, under
    /// its locks, before the check writes anything.
    async fn require_calendar_unheld(&self, tx: &Transaction<'_>) -> Result<()> {
        self.verify_transaction(tx).await.map_err(unavailable)?;
        let row = tx
            .query_one(
                &format!(
                    "SELECT restore_hold,admissions_hold FROM {}.control WHERE id",
                    self.namespace
                ),
                &[],
            )
            .await
            .map_err(unavailable)?;
        if row.get::<_, bool>(0) {
            return Err(restore_held());
        }
        if row.get::<_, bool>(1) {
            return Err(admissions_held());
        }
        Ok(())
    }

    async fn begin_calendar_audit(
        &self,
        action: &str,
        definition: &Definition,
        trigger_id: &str,
    ) -> Result<AuditRequest> {
        self.security
            .audit
            .begin(
                AUDIT_SCHEMA,
                Uuid::new_v4().to_string(),
                serde_json::json!({
                    "action":action,
                    "workflowRef":self.reference("workflow-v1",&definition.workflow.id),
                    "triggerRef":self.reference("calendar-trigger-v1",trigger_id),
                    "outcome":"unknown"
                }),
                serde_json::json!({"action":action,"outcome":"unknown"}),
            )
            .await
            .map_err(|_| refused("audit-unavailable", "durable audit is unavailable"))
    }

    /// Finish a calendar audit request as `audited` does: `accepted` once the
    /// cursor transaction committed an admission or reschedule, `unknown`
    /// otherwise.
    async fn finish_calendar_audit<T>(
        request: AuditRequest,
        action: &str,
        result: &Result<Option<T>>,
        accepted: impl FnOnce(&T) -> Value,
    ) -> Result<()> {
        let record = match result {
            Ok(Some(value)) => accepted(value),
            Ok(None) | Err(_) => serde_json::json!({"action":action,"outcome":"unknown"}),
        };
        request.finish(record).await.map_err(|_| {
            refused(
                "audit-response-unavailable",
                "the calendar check may have committed; inspect the durable cursor and run before retrying",
            )
        })
    }

    /// Whether something holds a run, as SQL text. `alias` ends with a dot, or
    /// is empty. A run that has ended is not held any more, whatever a release
    /// that could still read its definition left in the column.
    fn held(alias: &str) -> String {
        format!("({alias}hold_code IS NOT NULL AND {alias}state NOT IN ({ENDED_STATES}))")
    }

    /// The failure that status shows. A hold covers the failure of the run
    /// below it, and does not replace it.
    fn shown_failure() -> String {
        format!(
            "CASE WHEN {} THEN r.hold_code ELSE r.failure_code END",
            Self::held("r.")
        )
    }

    /// When the run entered the stop that status shows.
    fn shown_stop() -> String {
        format!(
            "CASE WHEN {} THEN r.held_at WHEN {} IN ({STOP_STATES}) THEN r.state_since END",
            Self::held("r."),
            Self::status_state()
        )
    }

    /// The state that status shows. What has ended stays ended, whatever its
    /// step or a hold says.
    fn status_state() -> &'static str {
        "CASE WHEN r.restore_review_required THEN 'attention' WHEN r.state IN ('finished','expired','cancelled','cancelled-after-effect') THEN r.state WHEN r.hold_code IS NOT NULL THEN 'attention' WHEN r.cancel_requested OR r.state='attention' THEN r.state WHEN j.state IN ('pending','leased') THEN 'running' WHEN j.state='unknown' THEN 'attention' WHEN j.state='expired' THEN 'expired' WHEN j.state='dead-lettered' THEN 'failed' ELSE r.state END"
    }

    /// The value of `runs.state_since` for a write that stores `state`, a bound
    /// parameter. Every stop takes the time of its write. A run under restore
    /// review is shown in `attention` whatever its step does, so it keeps the
    /// time while the stored run goes on.
    fn state_since(state: &str) -> String {
        format!(
            "CASE WHEN {state} IN ({STOP_STATES}) THEN transaction_timestamp() WHEN restore_review_required THEN state_since END"
        )
    }

    fn status_select(&self) -> String {
        format!(
            "SELECT r.workflow_id,r.workflow_version,r.definition_digest,r.binding_digest,r.step,{},r.outcome,{failure},r.admitted_at,r.deadline_at,j.next_attempt_at,j.uncertain,r.terminal_output,r.run_id,r.restore_review_required,r.cancel_requested,CASE WHEN NOT {held} THEN r.failure_path END,r.authored_cancel_requested,r.snapshot,r.stop_office IS NOT NULL AND {},(SELECT jsonb_build_object('step',w.step,'body',w.body) FROM {ns}.run_work w WHERE w.run_id=r.run_id AND w.visit=0 AND w.state='open'),r.revision_finding,(SELECT w.resolved_by FROM {ns}.run_work w WHERE w.run_id=r.run_id AND w.visit=0),{stop},(SELECT w.recorded_at FROM {ns}.run_work w WHERE w.run_id=r.run_id AND w.visit=0),r.case_reference FROM {ns}.runs r JOIN {ns}.jobs j ON j.run_id=r.run_id AND j.step=r.step",
            Self::status_state(), self.stopped_predicate(), failure = Self::shown_failure(), held = Self::held("r."), stop = Self::shown_stop(), ns = self.namespace
        )
    }

    pub async fn status(&self, run: Uuid) -> Result<RunStatus> {
        let client = self.client().await.map_err(unavailable)?;
        let row = client
            .query_opt(
                &format!("{} WHERE r.run_id=$1", self.status_select()),
                &[&run],
            )
            .await
            .map_err(unavailable)?
            .ok_or_else(|| refused("run-absent", "run was not found"))?;
        self.status_from_row(&row)
    }

    /// Most recently admitted runs. The bound also limits authored final outputs.
    pub async fn list_runs(&self, limit: u32) -> Result<Vec<RunStatus>> {
        if !(1..=100).contains(&limit) {
            return Err(refused(
                "list-limit-invalid",
                "choose a run list limit between 1 and 100",
            ));
        }
        let client = self.client().await.map_err(unavailable)?;
        let rows = client
            .query(
                &format!(
                    "{} ORDER BY r.admitted_at DESC,r.run_id DESC LIMIT $1",
                    self.status_select()
                ),
                &[&i64::from(limit)],
            )
            .await
            .map_err(unavailable)?;
        rows.iter().map(|row| self.status_from_row(row)).collect()
    }

    fn run_list_flows(allowed_flows: &[String]) -> Result<Vec<String>> {
        if allowed_flows.len() > 64
            || allowed_flows
                .iter()
                .any(|flow| flow.is_empty() || flow.len() > 128)
        {
            return Err(refused(
                "list-workflow-invalid",
                "choose at most 64 bounded nonempty workflow identities",
            ));
        }
        let mut flows = allowed_flows.to_vec();
        flows.sort_unstable();
        flows.dedup();
        Ok(flows)
    }

    fn run_list_filter_binding(&self, filter: &RunListFilter) -> Result<String> {
        let filter = serde_json::to_vec(filter)
            .map_err(|_| unavailable("cannot bind the run-list filters"))?;
        Ok(self.security.keys.commitment(
            "run-list-filter",
            &[self.security.database_id.as_bytes(), &filter],
        ))
    }

    fn run_list_flow_binding(flows: &[String]) -> Result<String> {
        let value = serde_json::to_value(flows)
            .map_err(|_| unavailable("cannot bind the run-list flow policy"))?;
        let canonical = registry_platform_canonical_json::canonicalize_json(&value)
            .map_err(|_| unavailable("cannot bind the run-list flow policy"))?;
        Ok(hex::encode(domain_separated_sha256(
            b"registry-coordinator/run-list-flows/v1\0",
            &canonical,
        )))
    }

    fn run_list_anchor(
        &self,
        cursor: Option<&str>,
        actor: &Actor,
        flows: &[String],
        filter: &RunListFilter,
    ) -> Result<Option<(DateTime<Utc>, Uuid)>> {
        let Some(cursor) = cursor else {
            return Ok(None);
        };
        let invalid = || {
            refused(
                "request.invalid",
                "supply the cursor returned for this exact run list",
            )
        };
        if cursor.is_empty() || cursor.len() > MAX_RUN_LIST_CURSOR_BYTES {
            return Err(invalid());
        }
        let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| invalid())?;
        let value =
            registry_platform_canonical_json::parse_json_strict(&bytes).map_err(|_| invalid())?;
        let decoded: RunListCursor = serde_json::from_value(value).map_err(|_| invalid())?;
        if decoded.version != RUN_LIST_CURSOR_VERSION
            || decoded.owner != self.owner(actor)?
            || decoded.operator != actor.operator
            || decoded.flow_binding != Self::run_list_flow_binding(flows)?
            || decoded.filter_binding != self.run_list_filter_binding(filter)?
        {
            return Err(invalid());
        }
        Ok(Some((decoded.at, decoded.run_id)))
    }

    fn run_list_cursor(
        &self,
        status: &RunStatus,
        actor: &Actor,
        flows: &[String],
        filter: &RunListFilter,
    ) -> Result<String> {
        let document = serde_json::to_vec(&RunListCursor {
            version: RUN_LIST_CURSOR_VERSION,
            at: match filter.order {
                RunListOrder::Admitted => status.admitted_at,
                RunListOrder::Deadline => status.deadline_at,
            },
            run_id: status.run_id,
            owner: self.owner(actor)?,
            operator: actor.operator,
            flow_binding: Self::run_list_flow_binding(flows)?,
            filter_binding: self.run_list_filter_binding(filter)?,
        })
        .map_err(|_| unavailable("cannot encode the run-list cursor"))?;
        let cursor = URL_SAFE_NO_PAD.encode(document);
        if cursor.len() > MAX_RUN_LIST_CURSOR_BYTES {
            return Err(unavailable("cannot encode the run-list cursor"));
        }
        Ok(cursor)
    }

    /// A consistent, read-only view of progress and whether same-command recovery
    /// is available under the caller's current configured binding.
    pub async fn inspect(&self, run: Uuid, current_binding_digest: &str) -> Result<RunInspection> {
        self.inspect_bound(run, InspectionBinding::Supplied(current_binding_digest))
            .await
    }

    async fn inspect_runtime(
        &self,
        run: Uuid,
        runtime: &crate::runtime::RuntimeConfig,
    ) -> Result<RunInspection> {
        self.inspect_bound(run, InspectionBinding::RecordedOrRuntime(runtime))
            .await
    }

    async fn inspect_bound(
        &self,
        run: Uuid,
        binding: InspectionBinding<'_>,
    ) -> Result<RunInspection> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        let row = tx
            .query_opt(
                &format!("{} WHERE r.run_id=$1", self.status_select()),
                &[&run],
            )
            .await
            .map_err(unavailable)?
            .ok_or_else(|| refused("run-absent", "run was not found"))?;
        let status = self.status_from_row(&row)?;
        let rows = tx.query(&format!("SELECT step,state,generation,attempt,next_attempt_at,lease_expires_at,command IS NOT NULL,uncertain,receipt_expired,failure_code,failure_path,hold_detail FROM {}.jobs WHERE run_id=$1 ORDER BY updated_at,step LIMIT 65", self.namespace), &[&run]).await.map_err(unavailable)?;
        if rows.len() > 64 {
            return Err(refused(
                "run-state-invalid",
                "durable step state exceeds the workflow bound",
            ));
        }
        let mut steps = rows
            .iter()
            .map(|row| {
                let step: String = row.get(0);
                let hold_detail = row
                    .get::<_, Option<Value>>(11)
                    .map(|sealed| self.open_value(run, "hold-detail", &step, &sealed))
                    .transpose()?;
                Ok(StepStatus {
                    step,
                    state: row.get(1),
                    generation: row.get(2),
                    attempt: row.get(3),
                    next_due_at: row.get(4),
                    lease_expires_at: row.get(5),
                    command_prepared: row.get(6),
                    // Nobody knows how an unconfirmed withdrawal ended. The
                    // stored mark is cleared so that its duty can be closed.
                    uncertain: row.get::<_, bool>(7)
                        || row.get::<_, Option<&str>>(9) == Some(WITHDRAWAL_UNCONFIRMED),
                    receipt_expired: row.get(8),
                    failure_code: row.get(9),
                    failure_path: row.get(10),
                    hold_detail,
                    connection: None,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let row = tx.query_one(&format!("SELECT r.snapshot,j.state,j.receipt_expired,j.pure OR r.deadline_at>transaction_timestamp(),r.cancel_requested,r.payload_erased_at, (SELECT restore_hold FROM {0}.control WHERE id), ({1}) AND NOT r.restore_review_required, EXISTS(SELECT 1 FROM {0}.completion_waits w WHERE w.run_id=r.run_id AND w.step=r.step),r.outputs FROM {0}.runs r JOIN {0}.jobs j ON j.run_id=r.run_id AND j.step=r.step WHERE r.run_id=$1", self.namespace,self.terminal_retention_predicate()), &[&run]).await.map_err(unavailable)?;
        let deadline_allows_retry: bool = row.get(3);
        // Only genuinely settled terminal history may use its recorded binding.
        // Decide inside this same repeatable-read inspection, never from a stale
        // HTTP status label. Recovery targets must still resolve current bindings.
        let settled: bool = row.get(7);
        let current_binding_digest = match binding {
            InspectionBinding::Supplied(digest) => digest.to_owned(),
            InspectionBinding::RecordedOrRuntime(_) if settled => status.binding_digest.clone(),
            InspectionBinding::RecordedOrRuntime(runtime) => {
                let sealed: Option<Value> = row.get(0);
                let snapshot: RunSnapshot = self.open_value(
                    run,
                    "snapshot",
                    "",
                    sealed.as_ref().ok_or_else(|| {
                        refused(
                            "payload-erased",
                            "this run retains only its spent-key tombstone",
                        )
                    })?,
                )?;
                match self.definition(&snapshot) {
                    Ok(definition) => runtime.binding_digest_for(&definition.workflow).map_err(|error| error.suggest("restore this run's original connections before inspecting or recovering unresolved work"))?,
                    // A run whose retained definition does not restore keeps
                    // its recorded binding; its recovery reason says why it
                    // cannot retry.
                    Err(_) => status.binding_digest.clone(),
                }
            }
        };
        let snapshot: Option<Value> = row.get(0);
        let restored = snapshot.as_ref().and_then(|value| {
            self.open_value::<RunSnapshot>(run, "snapshot", "", value)
                .ok()
        });
        let definition = restored
            .as_ref()
            .and_then(|snapshot| self.definition(snapshot).ok());
        let receipt_only = restored.as_ref().zip(definition.as_ref()).is_some_and(|(snapshot,definition)|
            matches!(definition.workflow.steps.get(&status.step), Some(Step::Call {call,..}) if snapshot.receipt_only(call.operation)));
        let connection_of = |step: &str| {
            let definition = definition.as_ref()?;
            definition.workflow.connection_of(step).map(str::to_owned)
        };
        for step in &mut steps {
            step.connection = connection_of(&step.step);
        }
        let connection = connection_of(&status.step);
        let operation = definition.as_ref().and_then(|definition| {
            match definition.workflow.steps.get(&status.step) {
                Some(Step::Call { call, .. }) => Some(call.operation.identity()),
                _ => None,
            }
        });
        let (outputs, review_ids) = row
            .get::<_, Option<Value>>(9)
            .map(|sealed| self.open_value::<StoredOutputs>(run, "outputs", "", &sealed))
            .transpose()?
            .map(|stored| (stored.outputs, stored.review_ids))
            .unzip();
        let mut effects = Vec::new();
        let mut waits = Vec::new();
        if definition.is_none() {
            let facts = restored
                .as_deref()
                .map(crate::definition::FrozenFacts::read)
                .unwrap_or_default();
            effects = self
                .saved_effects(&tx, run, &facts, outputs.as_ref())
                .await?;
        }
        if let Some(definition) = &definition {
            for step in &steps {
                let Some(Step::Call { call, .. }) = definition.workflow.steps.get(&step.step)
                else {
                    continue;
                };
                if !call.operation.has_dispatch_risk() {
                    continue;
                }
                let delivered = step.state == "delivered"
                    && outputs
                        .as_ref()
                        .and_then(|values| values.get(&step.step))
                        .is_some_and(|value| {
                            definition.operation_contract(call).is_ok_and(|contract| {
                                in_lane(|| contract.check_output(value)).is_ok()
                            })
                        });
                // A later visit that skips an open question has no output for it.
                let open = review_ids
                    .as_ref()
                    .is_some_and(|ids| ids.open_request(&step.step).is_some());
                // A receipt check of an ended run settles its last step and
                // saves no output.
                let settled_by_receipt = step.state == "delivered"
                    && step.step == status.step
                    && step.command_prepared
                    && call.operation.supports_read_receipt()
                    && matches!(
                        status.state.as_str(),
                        "cancelled" | "cancelled-after-effect" | "expired"
                    );
                let state = if step.uncertain {
                    Some(EffectState::Unknown)
                } else if delivered
                    || open
                    || settled_by_receipt
                    || (call.operation == crate::protocol::Operation::SubmitProposal
                        && step.command_prepared
                        && self
                            .prepared_command(&tx, run, &step.step)
                            .await?
                            .draft_accepted)
                {
                    Some(EffectState::Accepted)
                } else {
                    None
                };
                if let Some(state) = state {
                    effects.push(EffectStatus {
                        step: step.step.clone(),
                        operation: call.operation.identity(),
                        operation_revision: definition.workflow.operation(call).revision.clone(),
                        connection: call.connection.clone(),
                        state,
                    });
                }
            }
            let rows = tx.query(&format!("SELECT w.step,w.timeout_at,CASE WHEN j.state IN ('pending','leased') THEN j.next_attempt_at ELSE NULL END,w.not_before,w.interval_seconds,w.observations,w.started_at,w.last_observation,w.observed_at,w.state_since FROM {0}.completion_waits w JOIN {0}.jobs j ON j.run_id=w.run_id AND j.step=w.step WHERE w.run_id=$1 ORDER BY w.step LIMIT 65",self.namespace),&[&run]).await.map_err(unavailable)?;
            if rows.len() > 64 {
                return Err(refused(
                    "run-state-invalid",
                    "durable waits exceed the workflow bound",
                ));
            }
            for row in rows {
                let step: String = row.get(0);
                if definition
                    .workflow
                    .correction_routes
                    .values()
                    .any(|read| read == &step)
                {
                    let Step::Call { call, .. } = &definition.workflow.steps[&step] else {
                        return Err(refused(
                            "run-state-invalid",
                            "a correction has no source read",
                        ));
                    };
                    let timeout_at = row.get(1);
                    let interval = row.get::<_, i32>(4) as u32;
                    waits.push(WaitStatus {
                        accepted_step: step.clone(),
                        step,
                        completion: "revision".into(),
                        completion_revision: definition.workflow.operation(call).revision.clone(),
                        timeout_at,
                        next_observation_at: row.get(2),
                        not_before: row.get(3),
                        minimum_interval_seconds: interval,
                        observations: row.get::<_, i32>(5) as u32,
                        observation_limit: observation_limit(row.get(6), timeout_at, interval),
                        last_observation: None,
                        request_link: None,
                    });
                    continue;
                }
                let Some(Step::WaitFor { wait_for, .. }) = definition.workflow.steps.get(&step)
                else {
                    return Err(refused(
                        "run-state-invalid",
                        "a durable wait has no pinned completion",
                    ));
                };
                let completion = definition.completion(wait_for)?;
                let timeout_at = row.get(1);
                let interval = row.get::<_, i32>(4) as u32;
                let last_observation = match (
                    row.get::<_, Option<Value>>(7),
                    row.get::<_, Option<DateTime<Utc>>>(8),
                    row.get::<_, Option<DateTime<Utc>>>(9),
                ) {
                    (Some(proposal), Some(observed_at), Some(state_since)) => {
                        Some(LastObservation {
                            proposal: serde_json::from_value(proposal).map_err(|_| {
                                refused(
                                    "run-state-invalid",
                                    "a kept Proposal observation is unreadable",
                                )
                            })?,
                            observed_at,
                            state_since,
                        })
                    }
                    _ => None,
                };
                let request_link = (|| {
                    let InspectionBinding::RecordedOrRuntime(runtime) = binding else {
                        return None;
                    };
                    let Step::Call { call, .. } = definition.workflow.steps.get(&wait_for.step)?
                    else {
                        return None;
                    };
                    let connection = runtime.connections.get(&call.connection)?;
                    let accepted = outputs.as_ref()?.get(&wait_for.step)?;
                    match completion.kind {
                        CompletionKind::BregProposal {} => {
                            connection.request_link(accepted.get("proposalId")?.as_str()?)
                        }
                        CompletionKind::CaseworkResult {}
                            if !settled
                                && deadline_allows_retry
                                && step == status.step
                                && status.binding_digest == current_binding_digest =>
                        {
                            let accepted =
                                registry_review_protocol::ReviewRequestAccepted::deserialize(
                                    accepted,
                                )
                                .ok()?;
                            connection.casework_link(accepted.request_id)
                        }
                        _ => None,
                    }
                })();
                waits.push(WaitStatus {
                    step,
                    accepted_step: wait_for.step.clone(),
                    completion: wait_for.name.clone(),
                    completion_revision: completion.revision.clone(),
                    timeout_at,
                    next_observation_at: row.get(2),
                    not_before: row.get(3),
                    minimum_interval_seconds: interval,
                    observations: row.get::<_, i32>(5) as u32,
                    observation_limit: observation_limit(row.get(6), timeout_at, interval),
                    last_observation,
                    request_link,
                });
            }
        }
        let reason = if row.get::<_, Option<DateTime<Utc>>>(5).is_some() {
            Some(RetryBlockReason::PayloadErased)
        } else if status.binding_digest != current_binding_digest {
            Some(RetryBlockReason::BindingChanged)
        } else if row.get::<_, bool>(2) {
            Some(RetryBlockReason::ReceiptExpired)
        } else if !deadline_allows_retry {
            Some(RetryBlockReason::DeadlineReached)
        } else if status.restore_review_required {
            Some(RetryBlockReason::RestoreReviewRequired)
        } else if row.get::<_, bool>(4) {
            Some(RetryBlockReason::Cancelled)
        } else if row.get::<_, bool>(6) {
            Some(RetryBlockReason::RestoreHold)
        } else if definition.is_none() || definition_held(&status) {
            Some(RetryBlockReason::SnapshotIncompatible)
        } else if status.uncertain && receipt_only {
            Some(RetryBlockReason::MutationUncertain)
        } else if status.uncertain
            && operation.as_ref().is_some_and(|operation| {
                operation.recovery == crate::protocol::RecoverySemantics::HoldAfterDispatch
            })
        {
            Some(
                if operation.as_ref().is_some_and(|operation| {
                    operation.effect == crate::operations::EffectKind::Evaluation
                }) {
                    RetryBlockReason::EvaluationUncertain
                } else {
                    RetryBlockReason::MutationUncertain
                },
            )
        } else if !row.get::<_, bool>(8)
            && definition.as_ref().is_some_and(|definition| {
                matches!(
                    definition.workflow.steps.get(&status.step),
                    Some(Step::WaitFor { .. })
                )
            })
        {
            // A review wait that ended cannot read again.
            Some(RetryBlockReason::NotRecoverable)
        } else if definition
            .as_ref()
            .is_some_and(|definition| holds_unknown_answer(&status, definition))
        {
            // The office's answer is saved. Choosing again reads the same one.
            Some(RetryBlockReason::NotRecoverable)
        } else if status.failure_code.as_deref() == Some(sent::RECORD_UNREADABLE)
            || !matches!(
                row.get::<_, String>(1).as_str(),
                "unknown" | "dead-lettered"
            )
        {
            Some(RetryBlockReason::NotRecoverable)
        } else {
            None
        };
        let (mut follow_up, reminders) = self.inspect_work(&tx, run, definition.is_some()).await?;
        if let (Some(work), Some(definition), InspectionBinding::RecordedOrRuntime(runtime)) =
            (&mut follow_up, &definition, binding)
        {
            // A closed wait has no correlation row. Only link an unambiguous
            // original Casework request under its unchanged service identity.
            // A run stops at the wait, or at the request when it was cancelled
            // before the acceptance arrived. A new visit keeps the acceptance
            // of the answered request, which nobody has to close.
            if work.resolved_at.is_none()
                && !settled
                && status.binding_digest == current_binding_digest
            {
                let mut requests = definition.workflow.steps.iter().filter_map(|(name, step)| {
                    let Step::WaitFor {
                        wait_for,
                        on_timeout,
                        ..
                    } = step
                    else {
                        return None;
                    };
                    // A later wait for the same request is not a second one.
                    let stopped_here = *name == status.step
                        || step.result_of().is_none()
                            && (wait_for.step == status.step
                                || definition.workflow.withdraws(&status.step)
                                    == Some(wait_for.step.as_str()));
                    if !(status.state != "finished" && stopped_here
                        || on_timeout.as_ref() == Some(&status.step) && status.state == "finished")
                        || !matches!(
                            definition.completion(wait_for).ok()?.kind,
                            CompletionKind::CaseworkResult {}
                        )
                    {
                        return None;
                    }
                    let Step::Call { call, .. } = definition.workflow.steps.get(&wait_for.step)?
                    else {
                        return None;
                    };
                    let accepted = registry_review_protocol::ReviewRequestAccepted::deserialize(
                        outputs.as_ref()?.get(&wait_for.step)?,
                    )
                    .ok()?;
                    if !definition.workflow.correction_routes.is_empty()
                        && review_ids.as_ref()?.open_request(&wait_for.step)
                            != Some(accepted.request_id)
                    {
                        return None;
                    }
                    Some((&call.connection, accepted.request_id))
                });
                if let (Some((connection, id)), None) = (requests.next(), requests.next()) {
                    work.request_link = runtime
                        .connections
                        .get(connection)
                        .and_then(|c| c.casework_link(id));
                }
            }
        }
        // A command that was not allowed to go again can have a second effect,
        // whatever the service recognises.
        let refused_to_go = status
            .failure_code
            .as_deref()
            .is_some_and(|code| SEND_REFUSALS.contains(&code));
        let window = restored
            .as_ref()
            .zip(definition.as_deref())
            .filter(|_| status.uncertain && !refused_to_go)
            .and_then(|(snapshot, definition)| {
                self.repeat_window(snapshot, definition, &status.step)
            });
        let repeatable_until = match window {
            Some(window) => self
                .repeatable_until(&tx, run, &status.step, window)
                .await
                .map_err(unavailable)?,
            None => None,
        };
        tx.commit().await.map_err(unavailable)?;
        let next_action = (status.uncertain && receipt_only).then_some("reconcile");
        Ok(RunInspection {
            follow_up,
            reminders,
            run: status,
            steps,
            effects,
            waits,
            recovery: RecoveryStatus {
                next_action,
                retry_allowed: reason.is_none(),
                retry_authorized: None,
                reason,
                operation,
                connection,
                repeatable_until,
            },
            receipt_check: None,
        })
    }

    pub async fn retry_same(&self, run: Uuid, binding_digest: &str) -> Result<()> {
        self.retry_same_if(run, binding_digest, None).await
    }

    async fn retry_same_if(
        &self,
        run: Uuid,
        binding_digest: &str,
        expected: Option<&ExpectedRetry>,
    ) -> Result<()> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        let status_row = tx
            .query_opt(
                &format!("{} WHERE r.run_id=$1", self.status_select()),
                &[&run],
            )
            .await
            .map_err(unavailable)?
            .ok_or_else(|| refused("run-absent", "run was not found"))?;
        let status = self.status_from_row(&status_row)?;
        if status.binding_digest != binding_digest {
            return Err(refused(
                "binding-conflict",
                "retry requires the original connection binding",
            ));
        }
        let row = tx
            .query_one(
                &format!(
                    "SELECT j.receipt_expired,j.generation,r.snapshot,j.uncertain,j.failure_code,r.restore_review_required OR c.restore_hold,r.input,r.outputs FROM {0}.jobs j JOIN {0}.runs r ON r.run_id=j.run_id JOIN {0}.control c ON c.id WHERE j.run_id=$1 AND j.step=$2",
                    self.namespace
                ),
                &[&run, &status.step],
            )
            .await
            .map_err(unavailable)?;
        // Dispatch rechecks this exact job and generation under the replay lock.
        let generation: i64 = row.get(1);
        if expected.is_some_and(|e| e.step != status.step || e.generation != generation) {
            return Err(refused(
                "retry-refused",
                "inspect the current step and generation before retrying",
            ));
        }
        // A restore keeps back every retry, also one that names the right code.
        let restored: bool = row.get(5);
        let refuse_retry = |error: CoordinatorError| {
            if restored {
                refused("retry-refused", RETRY_AFTER_RESTORE)
            } else {
                error
            }
        };
        let named = Self::named_refusal(row.get(4), expected.and_then(|e| e.code.as_deref()))
            .map_err(refuse_retry)?;
        if row.get::<_, bool>(0) {
            return Err(refused(
                "receipt-expired",
                "receipt recovery expired; this run remains held for attention",
            ));
        }
        let sealed: Option<Value> = row.get(2);
        let snapshot: RunSnapshot = self.open_value(
            run,
            "snapshot",
            "",
            sealed.as_ref().ok_or_else(|| {
                refused("payload-erased", "only the spent-key tombstone is retained")
            })?,
        )?;
        let definition = self
            .definition(&snapshot)
            .map_err(|finding| Definition::run_refused(&finding, run, &status.workflow))?;
        // Only a start lifts the hold, so that replicas of two releases do not
        // undo each other.
        if definition_held(&status) {
            return Err(refused(
                "retry-refused",
                "this run is still held, although this version reads its definition; restart the service, which lifts the hold",
            ));
        }
        if holds_unknown_answer(&status, &definition) {
            return Err(refused(
                "retry-refused",
                "the office's answer is saved and this version does not know it; cancel the run and start it again on a version that does",
            ));
        }
        if row.get::<_, bool>(3) {
            if let Some(Step::Call { call, .. }) = definition.workflow.steps.get(&status.step) {
                if snapshot.receipt_only(call.operation) {
                    return Err(refused("mutation-uncertain","Check the original register receipt for this decision. Do not send another action."));
                }
                if let Some(refusal) = unknown_retry_refusal(call.operation) {
                    return Err(refusal);
                }
            }
        }
        tx.commit().await.map_err(unavailable)?;
        drop(client);
        let not_sent_again = || {
            refuse_retry(refused(
                "retry-refused",
                "only held work before its deadline can retry its original command",
            ))
        };
        let mut replay_store = self.clone();
        replay_store.replay_binding = Some(binding_digest.to_owned());
        replay_store.replay_named = named;
        // The replay accepts only this generation of the step, which has the same
        // values. A new start waits for its lock, so the evaluation comes first.
        if let Some(Step::WaitUntil { .. }) = definition.workflow.steps.get(&status.step) {
            let sealed = |column| {
                row.get::<_, Option<Value>>(column)
                    .ok_or_else(&not_sent_again)
            };
            let input: Value = self
                .open_value(run, "input", "", &sealed(6)?)
                .map_err(|_| not_sent_again())?;
            let stored: StoredOutputs = self
                .open_value(run, "outputs", "", &sealed(7)?)
                .map_err(|_| not_sent_again())?;
            let due = definition
                .evaluate(&status.step, &input, &stored.outputs)
                .and_then(|instant| crate::definition::parse_timestamp(&instant))
                .map_err(|_| not_sent_again())?;
            replay_store.replay_due = Some(due);
        }
        replay_store
            .dispatcher()?
            .replay(
                &JobKey::new(run, status.step).map_err(unavailable)?,
                generation,
            )
            .await
            .map_err(|_| not_sent_again())?;
        Ok(())
    }

    pub(crate) fn dispatcher(&self) -> Result<Dispatcher<Self>> {
        let mut store = self.clone();
        store.settling = Arc::default();
        store.dispatch(concat!("NOT control.restore_hold AND ", claimable_run!()))
    }

    /// The dispatchers that the lanes of one worker share: one claims, and
    /// records the attempts that sent nothing, the other records what a call
    /// did that the store let go. The claim binds the connections without a
    /// free lane as `$1`. A step that calls nobody passes every list, and a
    /// step of a connection does not pass [`EVERY_CONNECTION`]. A
    /// [`brake_rule`] touches only the steps that can wait. It holds them back,
    /// or it lets only the newest of them pass, among those with the fewest
    /// attempts: a step that failed before is not newer because it is due again.
    pub(crate) fn lane_dispatchers(&self) -> Result<LaneDispatchers> {
        const CLAIM: &str = concat!(
            "NOT control.restore_hold AND ",
            claimable_run!(),
            " AND (state.connection='' OR COALESCE(state.connection,'?') <> ALL($1::text[]) AND '*' <> ALL($1::text[]) AND (state.pausable IS NULL OR state.pausable || '!' || COALESCE(state.connection,'?') <> ALL($1::text[]) AND (state.pausable || '^' || COALESCE(state.connection,'?') <> ALL($1::text[]) OR NOT EXISTS (SELECT 1 FROM {schema}.jobs AS newer JOIN {schema}.runs AS run ON run.run_id = newer.run_id WHERE ",
            claimable_run!(),
            " AND newer.state = 'pending' AND newer.next_attempt_at <= transaction_timestamp() AND newer.connection = state.connection AND newer.pausable || '^' || newer.connection = ANY($1::text[]) AND (newer.attempt < state.attempt OR newer.attempt = state.attempt AND (newer.next_attempt_at, newer.run_id, newer.step) > (state.next_attempt_at, state.run_id, state.step))))))"
        );
        let mut store = self.clone();
        store.settling = Arc::default();
        let recording = store.recording().dispatch(CLAIM)?;
        Ok(LaneDispatchers {
            claiming: store.clone().dispatch(CLAIM)?,
            recording,
            store,
        })
    }

    /// A copy that only records what a call did that the store let go. The
    /// activation may have moved since then, so this copy does not compare the
    /// digest of the active packages or the applied settings. Every other check
    /// stays: the database, its version, the custody of the keys, the lease and
    /// the cancel.
    ///
    /// The answer is checked and routed with the definition sealed in the run,
    /// and an activation refuses to remove a workflow with open runs. This copy
    /// never claims, reserves or sends.
    fn recording(&self) -> Self {
        Self {
            recording: true,
            ..self.clone()
        }
    }

    fn dispatch(self, claim: &'static str) -> Result<Dispatcher<Self>> {
        let table = self.table.clone();
        Dispatcher::new(
            self,
            DispatchConfig {
                table,
                sql: DispatchSql {
                    // A run held because its retained definition does not
                    // restore is never claimed and never expires: it stays
                    // as it is until an operator acts.
                    claim: SelectSql {predicate:claim,..SELECT},
                    lapsed: SELECT_LAPSED,
                    expiry: Some(ExpirySql {
                        states: &[JobState::Pending],
                        select: SelectSql {
                            predicate:
                                "NOT state.pure AND run.deadline_at <= transaction_timestamp() AND run.hold_code IS NULL",
                            ..SELECT
                        },
                        order_by: "run.deadline_at",
                        lock_of: "state",
                    }),
                    target: SelectSql {
                        predicate: "state.step = run.step",
                        ..SELECT
                    },
                },
                attempt_timeout: AttemptTimeoutBound::for_long_calls(ATTEMPT_TIMEOUT, crate::external_http::LONGEST_ATTEMPT)
                .map_err(unavailable)?,
                replayable: &[JobState::Unknown, JobState::DeadLettered],
            },
        )
        .map_err(unavailable)
    }

    /// Freeze the exact dispatch command under a live fence before any effect.
    pub(crate) async fn freeze(
        &self,
        job: &LeasedJob<Job>,
        command: FrozenCommand,
    ) -> Result<FrozenCommand> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        let fence = job.fence();
        let row = tx.query_opt(&format!("SELECT command FROM {}.jobs WHERE run_id=$1 AND step=$2 AND generation=$3 AND attempt=$4 AND lease_token=$5 AND state='leased' AND lease_expires_at>transaction_timestamp() FOR UPDATE", self.namespace), &[&fence.id, &fence.part, &fence.generation, &fence.attempt, &fence.lease_token]).await.map_err(unavailable)?.ok_or_else(|| refused("lease-stale", "the worker no longer owns this step"))?;
        let existing: Option<Value> = row.get(0);
        let value = if let Some(value) = existing {
            value
        } else {
            let value = self.seal(fence.id, "command", fence.part, &command)?;
            tx.execute(
                &format!(
                    "UPDATE {}.jobs SET command=$3 WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&fence.id, &fence.part, &value],
            )
            .await
            .map_err(unavailable)?;
            value
        };
        tx.commit().await.map_err(unavailable)?;
        self.open_value(fence.id, "command", fence.part, &value)
    }

    /// If `step` is a `call` whose direct `next` is a `wait-for` observing
    /// `step` and declaring `onCancel`, return that wait step's name.
    pub(super) fn adjacent_cancellable_wait<'a>(
        definition: &'a Definition,
        step: &str,
    ) -> Option<&'a str> {
        let Some(Step::Call { next, .. }) = definition.workflow.steps.get(step) else {
            return None;
        };
        match definition.workflow.steps.get(next) {
            Some(Step::WaitFor {
                wait_for,
                on_cancel: Some(_),
                ..
            }) if wait_for.step == step => Some(next.as_str()),
            _ => None,
        }
    }

    async fn prepared_command(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
    ) -> Result<PreparedCommand> {
        let sealed = tx
            .query_one(
                &format!(
                    "SELECT command FROM {}.jobs WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await
            .map_err(unavailable)?
            .try_get(0)
            .map_err(unavailable)?;
        self.open_value(run, "command", step, &sealed)
    }

    /// Whether this job withdraws a review request. A run whose definition
    /// does not restore keeps the ordinary policy.
    fn is_withdrawal(&self, run: Uuid, step: &str, job: &Job) -> bool {
        self.job_definition(run, job)
            .is_ok_and(|definition| definition.workflow.withdraws(step).is_some())
    }

    fn job_definition(
        &self,
        run: Uuid,
        job: &Job,
    ) -> std::result::Result<Arc<Definition>, DispatchError> {
        let snapshot: RunSnapshot = self
            .open_value(run, "snapshot", "", &job.snapshot)
            .map_err(|_| DispatchError::Unavailable)?;
        self.definition(&snapshot)
            .map_err(|_| DispatchError::Unavailable)
    }

    /// A refusal can advance to another job. While holding the run lock,
    /// look for the accepted draft on any submit step, including this attempt.
    async fn cancellation_outcome(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        definition: &Definition,
    ) -> std::result::Result<RunOutcome, DispatchError> {
        let submits: Vec<_> = definition
            .workflow
            .steps
            .iter()
            .filter_map(|(name, step)| match step {
                Step::Call { call, .. }
                    if call.operation == crate::protocol::Operation::SubmitProposal =>
                {
                    Some(name.as_str())
                }
                _ => None,
            })
            .collect();
        if submits.is_empty() {
            return Ok(RunOutcome::Cancelled);
        }
        let rows = tx
            .query(
                &format!(
                    "SELECT step,command FROM {}.jobs WHERE run_id=$1 AND step=ANY($2)
                     AND command IS NOT NULL AND NOT uncertain",
                    self.namespace
                ),
                &[&run, &submits],
            )
            .await?;
        for row in rows {
            let command: PreparedCommand = self
                .open_value(run, "command", row.try_get(0)?, &row.try_get(1)?)
                .map_err(|_| DispatchError::Unavailable)?;
            if command.draft_accepted {
                return Ok(RunOutcome::CancelledAfterEffect);
            }
        }
        Ok(RunOutcome::Cancelled)
    }

    /// Apply a delivered step and return the run state it wrote.
    async fn apply_success(
        &self,
        tx: &Transaction<'_>,
        id: Uuid,
        step: &str,
        payload: Payload,
        detail: &Detail,
        cancel: StepCancelIntent,
    ) -> std::result::Result<&'static str, DispatchError> {
        let definition = self
            .definition(&payload.snapshot)
            .map_err(|_| DispatchError::Unavailable)?;
        let pending_wait = match cancel {
            StepCancelIntent::AuthoredPending => Self::adjacent_cancellable_wait(&definition, step),
            _ => None,
        };
        let deferred_to_wait = pending_wait.is_some_and(|wait_step| {
            detail.next.as_deref() == Some(wait_step)
                && !detail.routed_failure
                && !detail.completed_without_effect
        });
        let mut convert_to_ordinary_cancel =
            cancel == StepCancelIntent::AuthoredPending && !deferred_to_wait;
        let mut cancelled = cancel == StepCancelIntent::Ordinary || convert_to_ordinary_cancel;
        // A delivered local timer wake is not an accepted product effect. The
        // run is locked by write_attempt: check fresh database time here, not
        // the claim's captured deadline, before enqueueing even pure successors.
        // Actual accepted calls retain their receipt finalization semantics.
        if !cancelled
            && (matches!(
                definition.workflow.steps.get(step),
                Some(Step::WaitUntil { .. } | Step::WaitFor { .. })
            ) || definition.workflow.correction_routes.values().any(|read|read == step)
                || definition.workflow.deadline_follow_up.is_some() && matches!(definition.workflow.steps.get(step),Some(Step::Finish{..}|Step::Choose{..})))
            && tx
                .execute(
                    &format!(
                        "UPDATE {}.runs SET state='expired',failure_code='deadline-reached',failure_path=NULL,completed_at=clock_timestamp(),state_since=transaction_timestamp() WHERE run_id=$1 AND deadline_at<=clock_timestamp()",
                        self.namespace
                    ),
                    &[&id],
                )
                .await?
                > 0
        {
            if !matches!(payload.snapshot, RunSnapshot::Continuation{..}){
                self.record_handover(tx, id, step, definition.workflow.deadline_follow_up.as_ref()).await?;
            }
            return Ok("expired");
        }
        let dispatch_risk = matches!(definition.workflow.steps.get(step),Some(Step::Call{call,..}) if call.operation.has_dispatch_risk());
        if let (
            RunSnapshot::Continuation { authority, .. },
            Some(value),
            Some(Step::Call { call, .. }),
        ) = (
            &payload.snapshot,
            &detail.output,
            definition.workflow.steps.get(step),
        ) {
            if call.operation == crate::protocol::Operation::InvokeBregAction {
                let record = payload
                    .outputs
                    .get(&definition.workflow.start)
                    .ok_or(DispatchError::Unavailable)?;
                if !authority.matches_receipt(&definition.workflow, call, record, value) {
                    return Err(DispatchError::Unavailable);
                }
                self.close_disposition(tx, id, authority, value).await?;
            }
        }
        let service_deadline_routed = detail.service_deadline_routed && !cancelled;
        // The first visit of this step read the application. A later one waits
        // for the correction.
        let corrected = definition
            .workflow
            .corrections()
            .any(|[read, submit, _, _]| read == step && payload.outputs.contains_key(submit));
        let mut outputs = payload.outputs;
        let mut review_ids = payload.review_ids;
        let mut review_history = payload.review_history;
        if let Some(value) = &detail.output {
            // The step that owns this output. A withdrawal or a later wait
            // delivers the result of an earlier wait.
            let owner = detail.result_of.as_deref().unwrap_or(step);
            // Repeat the worker's check against the fenced checkpoint.
            // A failed attempt never spends a request or result identity.
            let accepted = if matches!(
                definition.workflow.steps.get(owner),
                Some(Step::WaitFor { .. })
            ) {
                definition
                    .workflow
                    .accept_answer(owner, value, &outputs, &mut review_ids)
            } else {
                definition
                    .workflow
                    .record_review_identity(owner, value, &mut review_ids)
            };
            if !accepted {
                return Err(DispatchError::Unavailable);
            }
            // A later visit replaces the current mapping outputs. Retain the
            // correlated receipt and verdict privately, without officer text or
            // a second copy of the application. The identity limit bounds this.
            if definition.workflow.corrections().any(|[read, _, wait, _]| {
                wait == owner && definition.workflow.correction_windows.contains_key(read)
            }) {
                let receipt = [
                    "requestId",
                    "resultId",
                    "subject",
                    "policy",
                    "submissionDigest",
                    "status",
                    "outcome",
                    "completedAt",
                ]
                .into_iter()
                .filter_map(|field| value.get(field).map(|v| (field.to_owned(), v.clone())))
                .collect::<serde_json::Map<_, _>>();
                review_history
                    .entry(owner.to_owned())
                    .or_default()
                    .push(Value::Object(receipt));
            }
            outputs.insert(owner.to_owned(), value.clone());
        }
        if let Some(next) = detail.next.as_deref() {
            definition.workflow.start_visit(step, next, &mut outputs);
        }
        // A check that leaves its wait open learned nothing. Each new text of
        // the same state would go into the log of the database and into every
        // backup.
        let learned_nothing = detail.output.is_none() && detail.next.is_none();
        // A known successful step must commit even when the authored mapping
        // for its following wait is invalid, or its review request cannot be
        // correlated. Keep the delivered step current; no runnable wait job or
        // replayable mutation is created on failure.
        let mut failure = None;
        let mut wait = None;
        let due = if !cancelled {
            match detail
                .next
                .as_deref()
                .map(|next| definition.workflow.steps.get(next))
            {
                Some(Some(Step::WaitUntil { .. })) => {
                    let mapped = definition
                        .evaluate(detail.next.as_deref().unwrap(), &payload.input, &outputs)
                        .ok()
                        .and_then(|value| {
                            value
                                .as_str()
                                .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
                        });
                    match mapped {
                        Some(value) => {
                            let due = value.with_timezone(&Utc);
                            let due = if definition.workflow.service_deadline.is_some()
                                && !service_deadline_routed
                            {
                                tx.query_one(
                                    &format!("SELECT LEAST($2::timestamptz,service_deadline_at) FROM {}.runs WHERE run_id=$1", self.namespace),
                                    &[&id, &due],
                                ).await?.get(0)
                            } else {
                                due
                            };
                            Some(SystemTime::from(due))
                        }
                        None => {
                            failure = Some("mapping-invalid");
                            None
                        }
                    }
                }
                Some(Some(Step::WaitFor { wait_for, .. })) => {
                    let follows = definition.completion(wait_for).is_ok_and(|contract| {
                        matches!(
                            contract.kind,
                            crate::definition::CompletionKind::BregProposal {}
                        )
                    });
                    match self.completion_wait_key(&definition, wait_for, &outputs) {
                        Some(key) => wait = Some((key, follows)),
                        None => failure = Some("protected-state-invalid"),
                    }
                    None
                }
                Some(None) => return Err(DispatchError::Unavailable),
                _ => None,
            }
        } else {
            None
        };
        if deferred_to_wait && failure.is_some() {
            convert_to_ordinary_cancel = true;
            cancelled = true;
        }
        let next = if cancelled || failure.is_some() {
            step
        } else {
            detail.next.as_deref().unwrap_or(step)
        };
        let state = if cancelled && dispatch_risk && !detail.completed_without_effect {
            "cancelled-after-effect"
        } else if cancelled {
            self.cancellation_outcome(tx, id, &definition)
                .await?
                .as_str()
        } else if failure.is_some() {
            "failed"
        } else if detail.outcome.is_some() {
            "finished"
        } else {
            "running"
        };
        let failure_code =
            failure.or_else(|| detail.failure_code.filter(|_| detail.routed_failure));
        let terminal = if !cancelled && detail.outcome.is_some() {
            detail
                .output
                .as_ref()
                .map(|v| self.seal(id, "terminal", "", v))
                .transpose()
                .map_err(|_| DispatchError::Unavailable)?
        } else {
            None
        };
        let mut notice: Option<(&str, i32)> = None;
        let correction_start = if detail.next.as_ref().is_some_and(|next| {
            definition.workflow.correction_routes.get(step) == Some(next)
                && definition.workflow.correction_windows.contains_key(next)
        }) {
            let [read, submit, decision, _] = definition
                .workflow
                .corrections()
                .find(|route| route[3] == step)
                .ok_or(DispatchError::Unavailable)?;
            // The end of the wait has to name a message that nobody reserved,
            // also when this definition cannot be read any more.
            let window = &definition.workflow.correction_windows[read];
            notice = window
                .notice
                .as_ref()
                .map(|_| (window.step.as_str(), review_ids.round(submit)));
            let result = outputs.get(decision).ok_or(DispatchError::Unavailable)?;
            Some(
                crate::definition::parse_timestamp(&result["completedAt"])
                    .map_err(|_| DispatchError::Unavailable)?,
            )
        } else {
            None
        };
        let sealed_outputs = (!learned_nothing)
            .then(|| {
                self.seal(
                    id,
                    "outputs",
                    "",
                    &StoredOutputs {
                        outputs,
                        review_ids,
                        review_history,
                    },
                )
            })
            .transpose()
            .map_err(|_| DispatchError::Unavailable)?;
        let outcome = if cancelled {
            None
        } else {
            detail.outcome.as_deref()
        };
        let advanced = tx
            .execute(
                &format!(
                    "UPDATE {}.runs
                     SET outputs=COALESCE($2,outputs),
                         step=$3,
                         state=$4,
                         outcome=$5,
                         terminal_output=$6,
                         failure_code=$7,
                         failure_path=NULL,
                         completed_at=CASE WHEN $4<>'running' THEN transaction_timestamp() ELSE NULL END,
                         state_since={},
                         service_deadline_at=CASE WHEN $8 THEN NULL ELSE service_deadline_at END,
                         cancel_requested=CASE WHEN $9 THEN true ELSE cancel_requested END,
                         authored_cancel_requested=CASE WHEN $9 THEN false ELSE authored_cancel_requested END,
                         authored_cancel_pending_step=CASE WHEN $9 THEN NULL ELSE authored_cancel_pending_step END
                     WHERE run_id=$1
                       AND (NOT $8 OR service_deadline_at<=clock_timestamp())",
                    self.namespace,
                    Self::state_since("$4")
                ),
                &[
                    &id,
                    &sealed_outputs,
                    &next,
                    &state,
                    &outcome,
                    &terminal,
                    &failure_code,
                    &service_deadline_routed,
                    &convert_to_ordinary_cancel,
                ],
            )
            .await?;
        if advanced != 1 {
            return Err(DispatchError::Unavailable);
        }
        // A read that leaves its wait open is not an entry of its own.
        if detail.recheck_seconds.is_none() {
            let moved = detail
                .next
                .as_deref()
                .filter(|_| !cancelled && failure.is_none());
            let done = (step, definition.workflow.steps.get(step));
            self.note_delivered(tx, id, done, detail, moved, corrected)
                .await?;
        }
        if state == "finished" {
            self.record_handover(tx, id, step, definition.workflow.follow_up.get(step))
                .await?;
        } else if state != "running"
            && !matches!(payload.snapshot, RunSnapshot::Continuation { .. })
        {
            // A failure or a cancel ends the run after its accepted call.
            self.record_handover(
                tx,
                id,
                step,
                definition.workflow.deadline_follow_up.as_ref(),
            )
            .await?;
        }
        if !cancelled && failure.is_none() {
            if let Some(next) = &detail.next {
                // Only a checked correction route may revisit a delivered
                // step. A fresh generation fences old leases. Unknown work
                // and prepared commands awaiting recovery stay untouched.
                let repeating = definition.workflow.repeats(next);
                let rearmed = repeating && tx.execute(&format!(
                    "UPDATE {}.jobs SET generation=generation+1,state='pending',attempt=0,
                     next_attempt_at=transaction_timestamp(),delivered_at=NULL,command=NULL,sent=NULL,
                     failure_code=NULL,failure_path=NULL,hold_detail=NULL,updated_at=transaction_timestamp()
                     WHERE run_id=$1 AND step=$2 AND state='delivered' AND NOT uncertain AND NOT receipt_expired",
                    self.namespace), &[&id,next]).await? == 1;
                if !rearmed {
                    self.enqueue_step(tx, id, &definition, next, due).await?;
                }
                let corrects = definition.workflow.correction_routes.get(step) == Some(next);
                if corrects {
                    wait = Some(("revision".into(), false));
                    self.note(
                        tx,
                        id,
                        history::Entry::at(history::kind::CORRECTION_ASKED, next),
                    )
                    .await?;
                }
                if let Some((key, follows)) = &wait {
                    // Rust counts the dates: the zone data of the server may
                    // differ from the data that checked this workflow.
                    // A correction window starts at the decision, even if the
                    // result was read late. A restart or a pending read never
                    // opens a new window.
                    let started_at: DateTime<Utc> = match correction_start {
                        Some(decided_at) => decided_at,
                        None => tx
                            .query_one("SELECT transaction_timestamp()", &[])
                            .await?
                            .get(0),
                    };
                    let window = definition.workflow.correction_windows.get(next);
                    let ends_at = match window.filter(|_| corrects) {
                        Some(window) => Some(definition.workflow.end_of(
                            crate::definition::TimeLimit::Seconds(window.timeout_seconds),
                            started_at,
                        )),
                        // Without a window the applicant has until the case ends.
                        None if corrects => None,
                        None => Some(definition.wait_ends_at(next, started_at)),
                    }
                    .transpose()
                    .map_err(|_| DispatchError::Unavailable)?;
                    tx.execute(
                        &format!(
                            "INSERT INTO {0}.completion_waits(run_id,step,wait_key,timeout_at,follows_proposal,started_at,notice_step,notice_visit)
                             SELECT $1,$2,$3,LEAST(r.deadline_at,r.service_deadline_at,$4::timestamptz),$5,$6::timestamptz,$7,$8 FROM {0}.runs r WHERE r.run_id=$1",
                            self.namespace
                        ),
                        &[
                            &id,
                            next,
                            key,
                            &ends_at,
                            follows,
                            &started_at,
                            &notice.map(|(step, _)| step),
                            &notice.map(|(_, visit)| visit),
                        ],
                    )
                    .await?;
                    self.note(
                        tx,
                        id,
                        history::Entry::at(history::kind::WAIT_STARTED, next),
                    )
                    .await?;
                }
                if let Some(wait_step) = pending_wait.filter(|_| deferred_to_wait) {
                    if !self
                        .route_authored_cancel(tx, id, wait_step, &definition, true)
                        .await?
                    {
                        return Err(DispatchError::Unavailable);
                    }
                }
            }
        }
        Ok(state)
    }

    /// Take a waiting step's authored cancellation edge while holding its
    /// job and run locks. The run's separate marker keeps later cancellation
    /// requests from setting the ordinary stop flag while cleanup dispatches.
    /// The operator's cancel wins over the service deadline: the cleanup
    /// path runs to its own end, so the edge ends the service deadline.
    async fn route_authored_cancel(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        definition: &Definition,
        settle_pending: bool,
    ) -> std::result::Result<bool, DispatchError> {
        let Some(Step::WaitFor {
            on_cancel: Some(next),
            ..
        }) = definition.workflow.steps.get(step)
        else {
            return Ok(false);
        };
        let changed = tx
            .execute(
                &format!(
                    "UPDATE {}.runs SET authored_cancel_requested=true,authored_cancel_pending_step=NULL,step=$3,state='running',outcome=NULL,terminal_output=NULL,failure_code=NULL,failure_path=NULL,completed_at=NULL,service_deadline_at=NULL,state_since=CASE WHEN restore_review_required THEN state_since END WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&run, &step, next],
            )
            .await?;
        if changed != 1 {
            return Ok(false);
        }
        if settle_pending {
            tx.execute(
                &format!(
                    "UPDATE {}.jobs SET state='cancelled',next_attempt_at=NULL,updated_at=transaction_timestamp() WHERE run_id=$1 AND step=$2 AND state='pending'",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await?;
        }
        self.settle_unsent(tx, run).await?;
        self.enqueue_step(tx, run, definition, next, None).await?;
        // Nobody answers for a message that a cancel ended, so none is named.
        self.end_waits(tx, run, step, Some(history::cause::CANCELLED))
            .await?;
        Ok(true)
    }

    /// End the review waits a run no longer has: the named step's when
    /// `step_ended` says why it ended, and every wait of a run that is settled
    /// or past its deadline. A failed run before its deadline keeps a wait an
    /// operator may still retry.
    ///
    /// A message about a correction that has not gone out ends with its wait.
    /// The answer names the ones whose applicant had time and was not told, for
    /// the service log after the commit.
    pub(crate) async fn end_waits(
        &self,
        tx: &Transaction<'_>,
        run: Uuid,
        step: &str,
        step_ended: Option<&'static str>,
    ) -> std::result::Result<Vec<StoppedRun>, DispatchError> {
        let ended = tx.query(
            &format!(
                "DELETE FROM {0}.completion_waits w USING {0}.runs r WHERE w.run_id=$1 AND r.run_id=w.run_id AND ((w.step=$2 AND $3) OR r.state IN ('finished','cancelled','cancelled-after-effect','expired') OR (r.state<>'running' AND r.deadline_at<=clock_timestamp())) RETURNING w.step,w.observations,r.state,w.notice_step,w.notice_visit,r.workflow_id",
                self.namespace
            ),
            &[&run, &step, &step_ended.is_some()],
        )
        .await?;
        let cause = |wait: &tokio_postgres::Row| {
            let waited: &str = wait.get(0);
            step_ended.filter(|_| waited == step).unwrap_or_else(|| {
                if wait.get::<_, &str>(2).starts_with("cancelled") {
                    history::cause::CANCELLED
                } else {
                    history::cause::CASE_LIMIT
                }
            })
        };
        // A correction that came anyway, or a cancel, leaves nobody to tell.
        let silent = ended.iter().find(|wait| {
            !matches!(
                cause(wait),
                history::cause::ANSWER | history::cause::CANCELLED
            )
        });
        if let Some(wait) = silent {
            if let Some(notice) = wait.get::<_, Option<&str>>(3) {
                self.keep_unreserved(tx, run, wait.get(5), notice, wait.get(4))
                    .await?;
            }
        }
        let mut untold = Vec::new();
        if !ended.is_empty() {
            let unsent = self.give_up_unsent(tx, run).await?;
            if let Some(wait) = silent {
                untold.extend(unsent.into_iter().map(|step| StoppedRun {
                    run,
                    workflow: wait.get(5),
                    step,
                    state: match wait.get(2) {
                        "attention" => "attention",
                        state => {
                            RunOutcome::from_state(state).map_or("running", RunOutcome::as_str)
                        }
                    },
                    code: continuity::NOTICE_NOT_SENT.to_owned(),
                }));
            }
        }
        for wait in &ended {
            let waited: &str = wait.get(0);
            let cause = cause(wait);
            let entry = history::Entry {
                cause: Some(cause),
                attempts: Some(wait.get(1)),
                ..history::Entry::at(history::kind::WAIT_ENDED, waited)
            };
            self.note(tx, run, entry).await?;
        }
        Ok(untold)
    }

    /// Permit a call of this attempt, or name what keeps it from going. The
    /// permit for the send of a command is given after the commit that marks
    /// the command as sent. The mark is the only place that compares a command
    /// with its first send, see `sent.rs`. Without `sending` nothing is marked.
    ///
    /// A hold, a restore review or a moved activation is an error, not a name:
    /// the attempt says nothing about the step, so nothing may be recorded for
    /// it. Its lease lapses, and the review or the next process decides. Only
    /// the withdrawal of a review takes the name of a hold or a review, because
    /// it is sent again until the run ends.
    pub(crate) async fn before_io<'a>(
        &self,
        job: &'a LeasedJob<Job>,
        sending: Option<Sending>,
    ) -> Result<std::result::Result<CallPermit<'a>, &'static str>> {
        let withdraws = || self.is_withdrawal(job.key.id(), job.key.part(), &job.job);
        let sending = sending.filter(|call| call.operation.has_dispatch_risk());
        let mut client = self.client().await.map_err(unavailable)?;
        let mut tx = client.transaction().await.map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        // Hold control through the intent commit so restore/cancel races have a
        // truthful winner; effects already past this fence remain uncertain.
        if let Err(error) = self.require_unheld(&tx).await {
            if error.code != "restore-hold" || !withdraws() {
                return Err(error);
            }
            tx.commit().await.map_err(unavailable)?;
            return Ok(Err("restore-hold"));
        }
        let fence = job.fence();
        let row = tx
            .query_opt(
                &format!(
                    "SELECT j.sent,j.uncertain,j.command,clock_timestamp(),CASE WHEN r.restore_review_required THEN 'restore-review-required' WHEN r.cancel_requested THEN 'cancelled' WHEN r.deadline_at<=clock_timestamp() THEN 'deadline-reached' END,
                            COALESCE(r.authored_cancel_pending_step=j.step,false)
                     FROM {}.jobs j JOIN {}.runs r ON r.run_id=j.run_id WHERE j.run_id=$1 AND j.step=$2 AND j.generation=$3 AND j.attempt=$4 AND j.lease_token=$5 AND j.state='leased' AND j.lease_expires_at>clock_timestamp() FOR UPDATE OF j,r",
                    self.namespace, self.namespace
                ),
                &[
                    &fence.id,
                    &fence.part,
                    &fence.generation,
                    &fence.attempt,
                    &fence.lease_token,
                ],
            )
            .await
            .map_err(unavailable)?;
        // Without a current lease nothing that this attempt reports is kept.
        let permitted = match &row {
            None => Err("attempt-timeout"),
            Some(row) => match row.get::<_, Option<&str>>(4) {
                Some("restore-review-required") => Err("restore-review-required"),
                Some("cancelled") => Err("cancelled"),
                Some(_) => Err("deadline-reached"),
                None => match sending {
                    None => Ok(None),
                    Some(call) => {
                        let database = self.this_database(&mut tx).await.map_err(unavailable)?;
                        self.next_sent(job, row, call, database)?.map(Some)
                    }
                },
            },
        };
        let mark = match permitted {
            Ok(mark) => mark,
            Err("restore-review-required") if !withdraws() => {
                return Err(refused(
                    "restore-review-required",
                    "review this run before its work continues",
                ));
            }
            Err(refusal) => {
                tx.commit().await.map_err(unavailable)?;
                return Ok(Err(refusal));
            }
        };
        if let Some(mark) = &mark {
            tx.execute(
                &format!(
                    "UPDATE {}.jobs SET uncertain=true,sent=$3 WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&fence.id, &fence.part, &mark.sent],
            )
            .await
            .map_err(unavailable)?;
            self.note_sent(&tx, fence.id, fence.part)
                .await
                .map_err(unavailable)?;
        }
        tx.commit().await.map_err(unavailable)?;
        if let Some(product) = mark.as_ref().and_then(|mark| mark.repeated_product) {
            self.metrics.record_automatic_repeat(product);
        }
        Ok(Ok(CallPermit {
            fence,
            marked: mark.is_some(),
            before: row.and_then(|row| row.get(0)),
            repeatable_until: mark.and_then(|mark| mark.repeatable_until),
        }))
    }

    /// [`Self::before_io`] directly before the send of the call itself. What
    /// the call does after this may be recorded when the activation moves
    /// meanwhile. A call over a change of the register gets its journal entry
    /// before the mark, so a refused entry leaves the step as it was.
    pub(crate) async fn before_send<'a>(
        &self,
        job: &'a LeasedJob<Job>,
        sending: Sending,
        register_change: Option<&RegisterChange>,
    ) -> Result<std::result::Result<CallPermit<'a>, &'static str>> {
        if let Some(change) = register_change {
            if let Err(refusal) = self.announce_register_change(job, change).await {
                return Ok(Err(refusal));
            }
        }
        let permit = self.before_io(job, Some(sending)).await?;
        if permit.is_ok() {
            job.job.let_go.store(true, Ordering::Release);
        }
        Ok(permit)
    }

    pub(crate) async fn accepted_command(
        &self,
        job: &LeasedJob<Job>,
        accepted_step: &str,
    ) -> Result<Option<FrozenCommand>> {
        let client = self.client().await.map_err(unavailable)?;
        let fence = job.fence();
        let row = client
            .query_opt(
                &format!(
                    "SELECT accepted.command FROM {0}.jobs accepted JOIN {0}.jobs waiting ON waiting.run_id=accepted.run_id WHERE accepted.run_id=$1 AND accepted.step=$6 AND accepted.state='delivered' AND NOT accepted.uncertain AND waiting.step=$2 AND waiting.generation=$3 AND waiting.attempt=$4 AND waiting.lease_token=$5 AND waiting.state='leased' AND waiting.lease_expires_at>clock_timestamp()",
                    self.namespace
                ),
                &[
                    &fence.id,
                    &fence.part,
                    &fence.generation,
                    &fence.attempt,
                    &fence.lease_token,
                    &accepted_step,
                ],
            )
            .await
            .map_err(unavailable)?;
        row.and_then(|row| row.get::<_, Option<Value>>(0))
            .map(|value| self.open_value(fence.id, "command", accepted_step, &value))
            .transpose()
    }

    /// The clock that reservations and deadlines use, to bound what a read or a
    /// call returned while it was in flight.
    pub(crate) async fn database_now(&self) -> Result<DateTime<Utc>> {
        self.client()
            .await
            .map_err(unavailable)?
            .query_one("SELECT clock_timestamp()", &[])
            .await
            .map(|row| row.get(0))
            .map_err(unavailable)
    }

    /// Reserve one observation before network I/O. The persisted spacing and
    /// count survive worker death and lease recovery; a signal cannot bypass
    /// either. The ceiling is derived from duration and the effective interval,
    /// which counts from the saved answer. An attempt may last longer than it.
    pub(crate) async fn begin_observation(
        &self,
        job: &LeasedJob<Job>,
        interval: u32,
        require_final_read: bool,
        has_opening_read: bool,
    ) -> Result<Option<ObservationPermit>> {
        let interval = i32::try_from(interval.clamp(
            WAIT_READ_SPACING_SECONDS,
            crate::operations::MAXIMUM_OBSERVATION_INTERVAL_SECONDS,
        ))
        .map_err(unavailable)?;
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        let fence = job.fence();
        let valid = tx
            .query_opt(
                &format!(
                    "SELECT run_id FROM {}.jobs WHERE run_id=$1 AND step=$2 AND generation=$3 AND attempt=$4 AND lease_token=$5 AND state='leased' AND lease_expires_at>clock_timestamp() FOR UPDATE",
                    self.namespace
                ),
                &[
                    &fence.id,
                    &fence.part,
                    &fence.generation,
                    &fence.attempt,
                    &fence.lease_token,
                ],
            )
            .await
            .map_err(unavailable)?;
        if valid.is_none() {
            tx.commit().await.map_err(unavailable)?;
            return Ok(None);
        }
        let Some(row) = tx
            .query_opt(
                &format!(
                    "SELECT w.timeout_at,clock_timestamp(),w.not_before,w.observations,w.started_at,GREATEST(w.interval_seconds,$3),COALESCE(w.timeout_at=r.service_deadline_at,false),w.wait_key='revision' FROM {0}.completion_waits w JOIN {0}.runs r ON r.run_id=w.run_id WHERE w.run_id=$1 AND w.step=$2 FOR UPDATE OF w",
                    self.namespace
                ),
                &[&fence.id, &fence.part, &interval],
            )
            .await
            .map_err(unavailable)?
        else {
            tx.commit().await.map_err(unavailable)?;
            return Ok(None);
        };
        let timeout: DateTime<Utc> = row.get(0);
        let now: DateTime<Utc> = row.get(1);
        let not_before: DateTime<Utc> = row.get(2);
        let observations: i32 = row.get(3);
        let started: DateTime<Utc> = row.get(4);
        let interval: i32 = row.get(5);
        // The accepted GET is already sealed with the run. Reserving it like a
        // new read here would lose that answer if the worker died before commit.
        if has_opening_read && observations == 0 {
            tx.commit().await.map_err(unavailable)?;
            return Ok(Some(ObservationPermit::Opening {
                interval,
                at_service_deadline: started >= timeout && row.get::<_, bool>(6),
            }));
        }
        let timed_out = now >= timeout;
        let service_deadline = timed_out && row.get::<_, bool>(6);
        // Ordinary polling stops at the activity limit even after downtime.
        // Only a report with a mandatory final read may start one at expiry.
        if (has_opening_read && timed_out && !require_final_read)
            || (service_deadline && row.get::<_, bool>(7))
        {
            tx.commit().await.map_err(unavailable)?;
            return Ok(Some(ObservationPermit::TimedOut { service_deadline }));
        }
        let ceiling = observation_limit(started, timeout, interval as u32);
        if now < not_before {
            tx.commit().await.map_err(unavailable)?;
            return Ok(Some(if timed_out && !require_final_read {
                ObservationPermit::TimedOut { service_deadline }
            } else {
                let next = if require_final_read {
                    not_before
                } else {
                    not_before.min(timeout)
                };
                ObservationPermit::Pause {
                    seconds: ((next - now).num_milliseconds().max(1) as u64).div_ceil(1000) as u32,
                }
            }));
        }
        if observations as u32 >= ceiling {
            tx.commit().await.map_err(unavailable)?;
            return Ok(Some(if timed_out && !require_final_read {
                ObservationPermit::TimedOut { service_deadline }
            } else {
                ObservationPermit::Exhausted
            }));
        }
        tx.execute(
            &format!(
                "UPDATE {}.completion_waits SET read_at=$3,not_before=$3::timestamptz+$4::integer*interval '1 second',observations=observations+1,interval_seconds=$4 WHERE run_id=$1 AND step=$2",
                self.namespace
            ),
            &[&fence.id, &fence.part, &now, &interval],
        )
        .await
        .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        Ok(Some(ObservationPermit::Observe {
            timeout_at: timeout,
            observed_at: now,
            started_at: started,
            timed_out,
            service_deadline,
        }))
    }

    /// Bring forward the next read of every wait for this request on this
    /// connection, to no sooner than thirty seconds after its last read. A
    /// wait whose read is in flight records the wake, and that read
    /// schedules one more. A request no wait names changes nothing.
    pub async fn wake(&self, connection: &str, request: Uuid) -> Result<()> {
        let key = self.wait_key(connection, request);
        self.wake_where("w.wait_key=$1", &[&key], None).await
    }

    /// `wake` for the one wait of a run's step, as the operator asked.
    pub(crate) async fn wake_step(&self, run: Uuid, step: &str) -> Result<()> {
        let one = "w.run_id=$1 AND w.step=$2";
        self.wake_where(one, &[&run, &step], Some((run, step)))
            .await
    }

    /// Wake the waits a filter over `w` (the wait row) names. `asked` is the
    /// one wait that an operator named.
    async fn wake_where(
        &self,
        filter: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
        asked: Option<(Uuid, &str)>,
    ) -> Result<()> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        // Dispatch's lock order: a job row before anything that names it.
        tx.query(
            &format!(
                "SELECT j.run_id FROM {0}.completion_waits w JOIN {0}.jobs j ON j.run_id=w.run_id AND j.step=w.step WHERE {filter} ORDER BY j.run_id,j.step FOR UPDATE OF j",
                self.namespace
            ),
            params,
        )
        .await
        .map_err(unavailable)?;
        if let Some((run, step)) = asked {
            self.note_check_now(&tx, run, step)
                .await
                .map_err(unavailable)?;
        }
        tx.execute(
            &format!(
                "UPDATE {}.completion_waits w SET woken_at=clock_timestamp() WHERE {filter}",
                self.namespace
            ),
            params,
        )
        .await
        .map_err(unavailable)?;
        // A lapsed step keeps its pause until a read is allowed, also past the
        // end of the wait. See `decode_lapsed`.
        tx.execute(
            &format!(
                "UPDATE {0}.jobs j SET next_attempt_at=LEAST(j.next_attempt_at,LEAST(CASE WHEN j.failure_code IS DISTINCT FROM 'lease-lapsed' THEN w.timeout_at END,GREATEST(transaction_timestamp(),w.not_before))) FROM {0}.completion_waits w WHERE {filter} AND j.run_id=w.run_id AND j.step=w.step AND j.state='pending'",
                self.namespace
            ),
            params,
        )
        .await
        .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)
    }
}

/// Build the exact `RunStatus` for a freshly admitted run without a trailing
/// `SELECT` or snapshot decryption. Idempotent replays still read `status_owned`
/// because the existing run may have progressed or recorded `terminal_output`.
fn admitted_run_status(
    run_id: Uuid,
    definition: &Definition,
    binding_digest: &str,
    admitted_at: DateTime<Utc>,
    deadline_at: DateTime<Utc>,
    next_due_at: Option<DateTime<Utc>>,
) -> RunStatus {
    let step = definition.workflow.start.clone();
    let step_label = definition
        .workflow
        .presentation
        .steps
        .get(&step)
        .and_then(|metadata| metadata.get("label"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    RunStatus {
        run_id,
        workflow: definition.workflow.id.clone(),
        workflow_label: definition.workflow.presentation.label.clone(),
        // The answer to the caller who started the run, never to an operator.
        case_reference: None,
        workflow_revision: definition.digest.clone(),
        binding_digest: binding_digest.to_owned(),
        step,
        step_label,
        state: "running".to_owned(),
        outcome: None,
        output: None,
        failure_code: None,
        failure_path: None,
        admitted_at,
        deadline_at,
        next_due_at,
        uncertain: false,
        restore_review_required: false,
        cancel_requested: false,
        authored_cancel_requested: false,
        office: None,
        office_label: None,
        revision_finding: None,
        follow_up_resolved_by: None,
        follow_up_recorded_at: None,
        stopped_at: None,
    }
}

impl Store {
    /// The names in a run's sealed snapshot. They are presentation only. Status
    /// stays the recovery view of a run whose snapshot cannot be opened, so that
    /// failure is logged and the names are omitted. The paths that act on the
    /// snapshot still refuse it.
    fn snapshot_names(
        &self,
        run: Uuid,
        sealed: Option<&Value>,
    ) -> crate::definition::SnapshotSummary {
        let read = |sealed: &Value| {
            let snapshot: RunSnapshot = self.open_value(run, "snapshot", "", sealed)?;
            crate::definition::snapshot_summary(&snapshot, snapshot.ending())
        };
        match sealed.map(read).transpose() {
            Ok(summary) => summary.unwrap_or_default(),
            Err(error) => {
                tracing::warn!(
                    run = %run,
                    code = %error.code,
                    "the run's workflow snapshot could not be read, so its status carries no labels or stopped-work office"
                );
                crate::definition::SnapshotSummary::default()
            }
        }
    }

    fn status_from_row(&self, row: &Row) -> Result<RunStatus> {
        let run_id: Uuid = row.get(13);
        let step: String = row.get(4);
        let mut summary = self.snapshot_names(run_id, row.get::<_, Option<Value>>(18).as_ref());
        let office = match row.get::<_, Option<Value>>(20) {
            Some(open) => {
                let (work, _, _) = self.handover(
                    run_id,
                    open["step"].as_str().unwrap_or_default(),
                    &open["body"],
                )?;
                Some(work.office)
            }
            None => summary.office.take().filter(|_| row.get(19)),
        };
        let office_label = office
            .as_ref()
            .and_then(|office| summary.offices.remove(office));
        let case_reference = self.shown_case_reference(
            run_id,
            summary.case_reference_label.take(),
            row.get::<_, Option<Value>>(25).as_ref(),
        );
        Ok(RunStatus {
            run_id,
            case_reference,
            workflow: row.get(0),
            workflow_label: summary.workflow_label,
            workflow_revision: row.get(2),
            binding_digest: row.get(3),
            step_label: crate::definition::step_label(&summary.steps, &step),
            step,
            state: row.get(5),
            outcome: row.get(6),
            failure_code: row.get(7),
            failure_path: row.get(16),
            admitted_at: row.get(8),
            deadline_at: row.get(9),
            next_due_at: row.get(10),
            uncertain: row.get(11),
            restore_review_required: row.get(14),
            cancel_requested: row.get(15),
            authored_cancel_requested: row.get(17),
            office,
            office_label,
            revision_finding: row.get(21),
            follow_up_resolved_by: row
                .get::<_, Option<&str>>(22)
                .map(ResolvedBy::parse)
                .transpose()?,
            follow_up_recorded_at: row.get(24),
            stopped_at: row.get(23),
            output: row
                .get::<_, Option<Value>>(12)
                .as_ref()
                .map(|value| self.open_value(row.get(13), "terminal", "", value))
                .transpose()?,
        })
    }
}

fn decode(row: &Row, first: usize) -> std::result::Result<Job, DispatchError> {
    let command: Option<Value> = row.try_get(first + 5)?;
    Ok(Job {
        snapshot: row.try_get(first)?,
        input: row.try_get(first + 1)?,
        outputs: row.try_get(first + 2)?,
        deadline_at: row.try_get(first + 3)?,
        binding_digest: row.try_get(first + 4)?,
        command,
        uncertain: row.try_get(first + 6)?,
        receipt_expired: row.try_get(first + 7)?,
        before_deadline: row.try_get(first + 8)?,
        pure: row.try_get(first + 9)?,
        start_identity: row.try_get(first + 10)?,
        cancel_requested: row.try_get(first + 11)?,
        restore_hold: row.try_get(first + 12)?,
        owner_hash: row.try_get(first + 13)?,
        restore_review_required: row.try_get(first + 14)?,
        authored_cancel_requested: row.try_get(first + 15)?,
        authored_cancel_pending_step: row.try_get(first + 16)?,
        service_deadline_at: row.try_get(first + 17)?,
        failure_code: row.try_get(first + 18)?,
        connection: row.try_get(first + 19)?,
        pausable: row
            .try_get::<_, Option<&str>>(first + 20)?
            .and_then(Asks::parse),
        let_go: Arc::default(),
        heard: Arc::default(),
        attempt_timeout: ATTEMPT_TIMEOUT,
        repeat: None,
        product_repeat_until: None,
    })
}
/// The pause that the read of this attempt asks for, counted from the record of
/// its answer, because a read can last long. It is NULL when this attempt read
/// nothing. `w` is the wait and `j` its job.
const AFTER_READ: &str =
    "(CASE WHEN w.read_at>=j.attempt_started_at THEN w.interval_seconds*interval '1 second' END)";
/// The least time between two reads of one review wait, whatever wakes it.
pub(crate) const WAIT_READ_SPACING_SECONDS: u32 =
    crate::operations::MINIMUM_OBSERVATION_INTERVAL_SECONDS;
/// How long one attempt may run, unless its connection has a longer call; its
/// lease lasts this long plus Dispatch's finalization allowance.
pub(crate) const ATTEMPT_TIMEOUT: Duration =
    Duration::from_secs(crate::operations::ATTEMPT_TIMEOUT_SECONDS);
/// Attempts a call step may make, the first included, before its run fails.
const MAXIMUM_ATTEMPTS: i16 = crate::operations::MAXIMUM_ATTEMPTS;
/// Delay before the second attempt; each later delay doubles it.
const RETRY_INITIAL_DELAY: Duration = Duration::from_secs(1);
/// The least pause before a command in doubt goes again by itself.
const REPEAT_MINIMUM_PAUSE: Duration = Duration::from_secs(30);
/// Longest automatic retry delay, and the ceiling on a product's `Retry-After`.
pub(crate) const RETRY_MAXIMUM_DELAY: Duration =
    Duration::from_secs(crate::operations::RETRY_MAXIMUM_DELAY_SECONDS);

/// Longest pause between two attempts of a withdrawal that Casework has not
/// confirmed.
const WITHDRAWAL_MAXIMUM_DELAY: Duration = Duration::from_secs(900);
/// How long before the run limit the last attempt of a withdrawal starts: the
/// attempt and its lease fit in.
const WITHDRAWAL_LAST_ATTEMPT_SECONDS: i32 = 30;
/// The failure code of a run, and of its withdrawal, that reached the run
/// limit before Casework confirmed: whether the request is closed is unknown.
pub(crate) const WITHDRAWAL_UNCONFIRMED: &str = "withdrawal-unconfirmed";

/// The failure code of a step after Casework says that it no longer keeps the
/// result. For a wait or a withdrawal, the review request of this run has
/// ended, and only how it ended is unknown.
///
/// For a question of the procedure's owner, Casework took the question about
/// this version of the record before, and no longer repeats its reply. The
/// office may have answered, or may still be working on it. If our service
/// identity changed since an earlier attempt, that request can be ours, so this
/// proves nothing about an open one.
pub(crate) const RESULT_EXPIRED: &str = "review-result-expired";

/// A withdrawal is sent again for as long as the run may last. Casework
/// repeats its first reply under the same key, and a run never goes on without
/// it. An attempt that would start after the run limit is not an early expiry:
/// the limit itself ends the run.
fn withdrawal_policy(job: &Job, on_uncertain: UncertainOutcome) -> JobPolicy {
    let ordinary = policy(job, on_uncertain);
    JobPolicy {
        maximum_attempts: i16::MAX,
        retry: RetrySchedule::Backoff(Backoff {
            initial: RETRY_INITIAL_DELAY,
            maximum: WITHDRAWAL_MAXIMUM_DELAY,
            multiplier: 2,
            jitter: Jitter::Equal,
        }),
        expires_at: ordinary.expires_at.filter(|_| !job.before_deadline),
        ..ordinary
    }
}

/// The policy for a step whose lease lapsed. While no command of it is in
/// doubt the step goes on by itself, up to the ordinary number of attempts, and
/// holds after the last one. A passed run limit does not hold it: the step is
/// due again, and the expiry sweep then ends the run and hands its work over.
///
/// A command that may have reached its service goes on only under the product
/// rule or a service declaration. After the last attempt, and
/// when the run limit comes first, it holds.
///
/// Any other command in doubt holds, and so does a step whose
/// definition does not restore, so one such run cannot stop every other lapse
/// from settling. After a restore only a read goes on.
fn lapsed_policy(job: &Job, definition: Option<&Definition>, step: &str) -> JobPolicy {
    let step = definition.and_then(|definition| definition.workflow.steps.get(step));
    let restoring = job.restore_hold || job.restore_review_required;
    let reads_again = matches!(step, Some(Step::Call { call, .. })
        if call.operation.recovery() == crate::protocol::RecoverySemantics::ReadAgain);
    let undoubted = step.is_some() && !job.uncertain && !restoring;
    let repeats = step.is_some() && job.repeats_by_itself() && !restoring;
    let mut policy = policy(
        job,
        if undoubted || reads_again || repeats {
            UncertainOutcome::RetryThenHold
        } else {
            UncertainOutcome::Hold
        },
    );
    if undoubted {
        policy.expires_at = None;
    }
    policy
}

/// The retry schedule after `attempt`, but no sooner than `least` from now.
fn no_sooner_than(
    retry: RetrySchedule,
    attempt: i16,
    least: chrono::Duration,
) -> std::result::Result<RetrySchedule, DispatchError> {
    // Dispatch keeps whole milliseconds, so round up.
    let least = least.to_std().unwrap_or_default() + Duration::from_millis(1);
    // The sample zero gives the shortest delay that the jitter allows.
    let shortest = u64::try_from(retry.delay_after(attempt, None, 0)?)
        .map_err(|_| DispatchError::Unavailable)?;
    if least <= Duration::from_millis(shortest) {
        return Ok(retry);
    }
    Ok(RetrySchedule::Backoff(Backoff {
        initial: least,
        maximum: least,
        multiplier: 1,
        jitter: Jitter::None,
    }))
}

/// A definite retryable answer waits 1, 2, 4, 8, 16, 32, 64, 128 and then 256
/// seconds, each with equal jitter (between half and all of that delay), before
/// the next attempt.
/// A product's bounded `Retry-After` is a floor on that wait, capped at five
/// minutes. A wait that would reach the run deadline is never scheduled: the
/// step expires the run there, the way a deadline already ends it. A busy
/// answer that may follow an effect is retried only when the longest such
/// wait clears the deadline; otherwise the worker holds the step as unknown,
/// so the same command can still be retried. The pauses of a command in doubt
/// that goes again by itself begin with [`Job::pause_before_repeat`]. Pure
/// steps call no product and carry no deadline of their own.
fn policy(job: &Job, on_uncertain: UncertainOutcome) -> JobPolicy {
    // The connection decides how long an attempt lasts. For a product this is
    // enough for the four sequential two-second HTTP exchanges of a task-grant
    // read. Dispatch owns the additional five-second lease finalization allowance.
    let initial = if job.repeats_by_itself() {
        job.pause_before_repeat()
    } else {
        RETRY_INITIAL_DELAY
    };
    JobPolicy {
        attempt_timeout: job.attempt_timeout,
        maximum_attempts: MAXIMUM_ATTEMPTS,
        retry: RetrySchedule::Backoff(Backoff {
            initial,
            maximum: RETRY_MAXIMUM_DELAY,
            multiplier: 2,
            jitter: Jitter::Equal,
        }),
        on_uncertain,
        expires_at: (!job.pure).then(|| job.deadline_at.into()),
    }
}

#[async_trait]
impl DispatchStore for Store {
    type Job = Job;
    type Record = Job;
    type Detail = Detail;
    type Context = Uuid;
    fn capture_context(&self) -> Uuid {
        Uuid::new_v4()
    }
    async fn connection(&self) -> std::result::Result<DispatchConnection, DispatchError> {
        Ok(Box::new(self.client().await?))
    }
    async fn verify_transaction(
        &self,
        tx: &Transaction<'_>,
    ) -> std::result::Result<(), DispatchError> {
        let row = tx
            .query_one(
                &format!(
                    "SELECT current_database(),database_id,schema_version,active_flows_digest,admission_key_commitment,state_key_commitments,active_settings FROM {}.control WHERE id",
                    self.namespace
                ),
                &[],
            )
            .await?;
        if row.get::<_, &str>(0) != self.database
            || row.get::<_, &str>(1) != self.security.database_id
            || row.get::<_, i32>(2) != SCHEMA_VERSION
            || row.get::<_, &str>(4) != self.admission_key_marker()
            || self
                .flows_digest
                .as_ref()
                .filter(|_| !self.recording)
                .is_some_and(|expected| row.get::<_, Option<&str>>(3) != Some(expected.as_str()))
            || !(self.recording || self.settings_applied(row.get(6)))
        {
            return Err(DispatchError::Unavailable);
        }
        self.security
            .keys
            .verify_custody(&self.security.database_id, &row.get::<_, Value>(5), false)
            .map_err(|_| DispatchError::Unavailable)?;
        if self.replay_binding.is_some() {
            // The replay-only clone acquires this lock in Dispatch's owned
            // transaction, so caller cancellation cannot release it early.
            // Admission and replay take this lock before any job lock; ordinary
            // worker transactions never acquire it.
            tx.query_one(
                &format!(
                    "SELECT id FROM {}.admission_lock WHERE id FOR UPDATE",
                    self.namespace
                ),
                &[],
            )
            .await?;
            self.require_unheld(tx)
                .await
                .map_err(|_| DispatchError::Unavailable)?;
        }
        Ok(())
    }
    fn decode_claim(
        &self,
        row: &Row,
        first: usize,
    ) -> std::result::Result<Decoded<Job>, ClaimRefusal> {
        let mut job = self
            .decode_job(row, first)
            .map_err(|_| ClaimRefusal::Unavailable)?;
        let run: Uuid = row.try_get(0).map_err(|_| ClaimRefusal::Unavailable)?;
        let step: String = row.try_get(1).map_err(|_| ClaimRefusal::Unavailable)?;
        // Only a reply that is not about this request is reported as maybe
        // sent, and it holds. An unclear reply is reported as transient.
        let definition = self
            .dispatch_definition(run, &step, row, &mut job)
            .ok()
            .flatten();
        let policy = if definition.is_some_and(|d| d.workflow.withdraws(&step).is_some()) {
            withdrawal_policy(&job, UncertainOutcome::Hold)
        } else {
            policy(&job, UncertainOutcome::Hold)
        };
        Ok(Decoded { policy, job })
    }
    fn claim_record(&self, job: &Job) -> Job {
        job.clone()
    }
    fn decode_lapsed(
        &self,
        row: &Row,
        first: usize,
    ) -> std::result::Result<Decoded<Job>, DispatchError> {
        let mut job = self.decode_job(row, first)?;
        let run: Uuid = row.try_get(0)?;
        let step: String = row.try_get(1)?;
        let definition = self.dispatch_definition(run, &step, row, &mut job)?;
        let now: DateTime<Utc> = row.try_get("lapsed_now")?;
        if job.uncertain && job.repeat == Some(RepeatWindow::Product) {
            let needed =
                chrono::Duration::from_std(job.pause_before_repeat() + job.attempt_timeout)
                    .map_err(|_| DispatchError::Unavailable)?;
            if job
                .product_repeat_until
                .is_none_or(|until| now + needed > until.min(job.deadline_at))
            {
                job.repeat = None;
            }
        }
        let mut policy = if definition
            .as_ref()
            .is_some_and(|d| d.workflow.withdraws(&step).is_some())
        {
            withdrawal_policy(&job, UncertainOutcome::Retry)
        } else {
            lapsed_policy(&job, definition.as_deref(), &step)
        };
        if job.uncertain && job.repeat == Some(RepeatWindow::Product) {
            // Equal jitter can halve the first pause. A lost send may still
            // be in progress at the receiver, even after the lease lapsed.
            policy.retry = no_sooner_than(
                policy.retry,
                row.try_get(3)?,
                chrono::Duration::from_std(job.pause_before_repeat())
                    .map_err(|_| DispatchError::Unavailable)?,
            )?;
        }
        // A wait reserves its next read before the read goes out. A claim
        // before that time only pauses, and a pause gives the attempts back, so
        // the retry waits at least that long. It also waits that long when the
        // wait ends before: the lapsed read may have missed an answer, and a
        // claim that is too early takes the timeout route without a last read.
        let not_before: Option<DateTime<Utc>> = row.try_get("wait_not_before")?;
        let timeout_at: Option<DateTime<Utc>> = row.try_get("wait_timeout_at")?;
        if let (Some(definition), Some(not_before), Some(timeout_at)) =
            (&definition, not_before, timeout_at)
        {
            let next = if reads_after_its_end(definition, &step) {
                not_before
            } else {
                not_before.min(timeout_at)
            };
            policy.retry = no_sooner_than(policy.retry, row.try_get(3)?, next - now)?;
        }
        // No dispatch intent was recorded, so nothing was sent, and a cancelled
        // step sends nothing later. End the step instead of holding or
        // repeating it, or it would keep the run's work open for good.
        let cancelled = job.cancel_requested
            || job.authored_cancel_pending_step.as_deref() == Some(step.as_str());
        if cancelled && !job.uncertain {
            policy.on_uncertain = UncertainOutcome::Retry;
            policy.maximum_attempts = 1;
        }
        // A cancelled command in doubt never goes again by itself.
        if cancelled && job.repeats_by_itself() {
            policy.on_uncertain = UncertainOutcome::Hold;
        }
        Ok(Decoded { policy, job })
    }
    fn decode_expired(&self, row: &Row, first: usize) -> std::result::Result<Job, DispatchError> {
        self.decode_job(row, first)
    }
    fn decode_expired_on_uncertain(
        &self,
        row: &Row,
        first: usize,
    ) -> std::result::Result<UncertainOutcome, DispatchError> {
        // A withdrawal has no receipt to look up, so a hold would never end.
        // The run expires instead, and says that the request may be open.
        if self.is_withdrawal(row.try_get(0)?, row.try_get(1)?, &decode(row, first)?) {
            return Ok(UncertainOutcome::Retry);
        }
        Ok(UncertainOutcome::RetryThenHold)
    }
    fn decode_target(
        &self,
        row: &Row,
        first: usize,
        key: &JobKey,
        action: TargetAction,
    ) -> std::result::Result<Option<Job>, DispatchError> {
        let job = self.decode_job(row, first)?;
        if self.replay_actor.as_ref().is_some_and(|actor| {
            !actor.operator && self.owner(actor).ok().as_deref() != Some(job.owner_hash.as_str())
        }) {
            return Ok(None);
        }
        if self
            .replay_binding
            .as_ref()
            .is_some_and(|binding| binding != &job.binding_digest)
        {
            return Ok(None);
        }
        // Enforce capability under Dispatch's replay fence, not just inspection.
        if matches!(action, TargetAction::Replay) && job.uncertain {
            let payload = self
                .payload(key.id(), key.part(), &job)
                .map_err(|_| DispatchError::Unavailable)?;
            let definition = self
                .definition(&payload.snapshot)
                .map_err(|_| DispatchError::Unavailable)?;
            if matches!(definition.workflow.steps.get(key.part()), Some(Step::Call {call, ..}) if !call.operation.can_retry_after_unknown() || payload.snapshot.receipt_only(call.operation))
            {
                return Ok(None);
            }
        }
        if matches!(action, TargetAction::Replay)
            && (job.cancel_requested
                || job.restore_review_required
                || job.restore_hold
                || job.receipt_expired
                || !job.pure && !job.before_deadline)
        {
            return Ok(None);
        }
        Ok(Some(job))
    }
    async fn write_replay(
        &self,
        tx: &Transaction<'_>,
        audit: &ReplayAudit<Job>,
    ) -> std::result::Result<(), DispatchError> {
        // The replay may have waited for the job lock behind a cancel. Its run
        // columns were read before that wait, so ask again: every cancel takes
        // the job lock first, and this replay holds it until it commits.
        let cancelled: bool = tx
            .query_one(
                &format!(
                    "SELECT cancel_requested FROM {}.runs WHERE run_id=$1",
                    self.namespace
                ),
                &[&audit.key.id()],
            )
            .await?
            .get(0);
        if cancelled {
            return Err(DispatchError::Unavailable);
        }
        let snapshot: RunSnapshot = self
            .open_value(audit.key.id(), "snapshot", "", &audit.record.snapshot)
            .map_err(|_| DispatchError::Unavailable)?;
        let definition = self
            .definition(&snapshot)
            .map_err(|_| DispatchError::Unavailable)?;
        // The next send removes the name from its record. The history keeps
        // that somebody allowed a second effect, and for which code.
        let entry = history::Entry {
            cause: self.replay_named,
            ..history::Entry::of_action(
                audit.key.part(),
                "retry-same",
                self.replay_actor.as_ref(),
                self.replay_reason.as_ref(),
            )
        };
        self.note(tx, audit.key.id(), entry).await?;
        if let Some(named) = self.replay_named {
            self.name_refusal(
                tx,
                audit.key.id(),
                audit.key.part(),
                named,
                audit.generation,
            )
            .await?;
        }
        match definition.workflow.steps.get(audit.key.part()) {
            Some(Step::WaitUntil { .. }) => {}
            // A retried review wait resumes only while its wait lasts: a wait
            // that ended has no row, and its replay is refused here, under
            // the same locks, before anything is runnable.
            Some(Step::WaitFor { .. }) => {
                let changed = tx
                    .execute(
                        &format!(
                            "UPDATE {}.completion_waits SET recheck_at=NULL WHERE run_id=$1 AND step=$2",
                            self.namespace
                        ),
                        &[&audit.key.id(), &audit.key.part()],
                    )
                    .await?;
                return if changed == 1 {
                    Ok(())
                } else {
                    Err(DispatchError::Unavailable)
                };
            }
            _ => return Ok(()),
        }
        let due = self.replay_due.ok_or(DispatchError::Unavailable)?;
        // Replays of held waits must retain their protected authored instant.
        // This runs after Dispatch's reset under the same job/control locks;
        // a refused schedule write cannot leave an immediately runnable job.
        let changed = tx.execute(
            &format!("UPDATE {0}.jobs j SET next_attempt_at=GREATEST(LEAST($3::timestamptz,r.service_deadline_at),transaction_timestamp()) FROM {0}.runs r WHERE r.run_id=j.run_id AND j.run_id=$1 AND j.step=$2 AND j.generation=$4 AND j.state='pending'", self.namespace),
            &[&audit.key.id(), &audit.key.part(), &due, &audit.generation],
        ).await?;
        if changed != 1 {
            return Err(DispatchError::Unavailable);
        }
        Ok(())
    }

    async fn write_attempt(
        &self,
        tx: &Transaction<'_>,
        job: &LeasedJob<Job>,
        audit: AttemptAudit<'_, Detail>,
    ) -> std::result::Result<(), DispatchError> {
        let AttemptAudit::Finished { sent, disposition } = audit else {
            return Ok(());
        };
        let detail = &sent.detail;
        let id = job.key.id();
        let step = job.key.part();
        // The worker could not read the definition, held the run and sent
        // nothing. `after_finished` puts the step back as it was.
        if detail.failure_code == Some(DEFINITION_REFUSED) {
            tx.execute(
                &format!(
                    "UPDATE {}.jobs SET failure_code=$3 WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&id, &step, &DEFINITION_REFUSED],
            )
            .await?;
            return Ok(());
        }
        // The hold detail describes this attempt only: a later attempt that
        // answers clears it.
        let hold_detail = detail
            .hold_detail
            .as_ref()
            .map(|value| self.seal(id, "hold-detail", step, value))
            .transpose()
            .map_err(|_| DispatchError::Unavailable)?;
        // The first attempt froze the command after claim. Read that command
        // in the completion transaction and keep the mark across retries.
        let marked_command = if detail.draft_accepted {
            let mut command = self
                .prepared_command(tx, id, step)
                .await
                .map_err(|_| DispatchError::Unavailable)?;
            if command.draft_accepted {
                None
            } else {
                command.draft_accepted = true;
                Some(
                    self.seal(id, "command", step, &command)
                        .map_err(|_| DispatchError::Unavailable)?,
                )
            }
        } else {
            None
        };
        tx.execute(&format!("UPDATE {}.jobs SET uncertain=$3,receipt_expired=receipt_expired OR $4,failure_code=COALESCE($5,failure_code),failure_path=CASE WHEN $5::text IS NULL THEN failure_path ELSE $6 END,hold_detail=$7,command=COALESCE($8,command) WHERE run_id=$1 AND step=$2", self.namespace), &[&id, &step, &detail.uncertain, &detail.receipt_expired, &detail.failure_code, &detail.failure_path, &hold_detail, &marked_command]).await?;
        if let Some(before) = &detail.marked_not_sent {
            // A code that a person named, the caller and the first time count
            // for a command that went out. This one did not.
            tx.execute(
                &format!(
                    "UPDATE {}.jobs SET sent=$3 WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&id, &step, before],
            )
            .await?;
            // While an earlier attempt is in doubt, "not sent" would say too much.
            if !detail.uncertain {
                self.note_not_sent(tx, id, step, detail.failure_code)
                    .await?;
            }
        }
        let state = if detail.recovery_hold {
            "attention"
        } else {
            match disposition {
                Disposition::Delivered if detail.outcome.is_some() => "finished",
                Disposition::Delivered | Disposition::RetryPending => "running",
                Disposition::Unknown => "attention",
                // An attempt that may have reached its receiver leaves the
                // effect unknown even when no retry follows it.
                _ if detail.uncertain => "attention",
                Disposition::Expired => "expired",
                _ => "failed",
            }
        };
        let cancellation = tx
            .query_one(
                &format!(
                    "SELECT cancel_requested,authored_cancel_pending_step FROM {}.runs WHERE run_id=$1 FOR UPDATE",
                    self.namespace
                ),
                &[&id],
            )
            .await?;
        let cancelled: bool = cancellation.get(0);
        let authored_cancel_step: Option<String> = cancellation.get(1);
        let cancel = StepCancelIntent::for_step(cancelled, authored_cancel_step.as_deref(), step);
        // A cancelled run sends nothing again, so its unclear attempt is held.
        let stop_repeat = cancel == StepCancelIntent::AuthoredPending
            && job.job.repeat == Some(RepeatWindow::Product);
        let state = if (cancelled || stop_repeat)
            && detail.uncertain
            && disposition == Disposition::RetryPending
        {
            "attention"
        } else {
            state
        };
        if authored_cancel_step.as_deref() == Some(step) {
            let payload = self
                .payload(id, step, &job.job)
                .map_err(|_| DispatchError::Unavailable)?;
            let definition = self
                .definition(&payload.snapshot)
                .map_err(|_| DispatchError::Unavailable)?;
            if self
                .route_authored_cancel(tx, id, step, &definition, false)
                .await?
            {
                return Ok(());
            }
        }
        let delivered = if disposition == Disposition::Delivered {
            Some(
                self.payload(id, step, &job.job)
                    .map_err(|_| DispatchError::Unavailable)?,
            )
        } else {
            None
        };
        if let Some(interval) = detail.opening_interval {
            // Count the saved reply exactly once, including a mismatched reply
            // that needs attention. A retry of that hold must obey the floor.
            let changed = tx
                .execute(
                    &format!(
                        "UPDATE {}.completion_waits SET observations=1, read_at=started_at,
                     not_before=started_at+$3::integer*interval '1 second', interval_seconds=$3
                     WHERE run_id=$1 AND step=$2 AND observations=0",
                        self.namespace
                    ),
                    &[&id, &step, &interval],
                )
                .await?;
            if changed != 1 && !cancelled {
                return Err(DispatchError::Unavailable);
            }
        }
        // Keep the timeout wake even when the read crossed the cutoff.
        // A mandatory final observation is then due as soon as the
        // reservation and any transport pause allow. The pause between two
        // reads counts from the commit of the answer, because a read can last
        // two minutes and the service then still gets its whole pause.
        let (recheck, final_read) = match (&delivered, detail.recheck_seconds) {
            (Some(payload), Some(seconds)) => {
                let definition = self
                    .definition(&payload.snapshot)
                    .map_err(|_| DispatchError::Unavailable)?;
                (
                    Some(i32::try_from(seconds).map_err(|_| DispatchError::Unavailable)?),
                    requires_final_read(&definition, step),
                )
            }
            _ => (None, false),
        };
        let pause = detail
            .observation_pause_seconds
            .map(i32::try_from)
            .transpose()
            .map_err(|_| DispatchError::Unavailable)?;
        // A read the Proposal answered replaces the kept observation. The
        // state's start time carries over while the state and turn stay the
        // same, and restarts when either changes.
        let observation = detail
            .follow
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|_| DispatchError::Unavailable)?;
        let changed = tx.execute(&format!(
            "UPDATE {0}.completion_waits w SET
                last_observation=COALESCE($5::jsonb,w.last_observation),
                observed_at=CASE WHEN $5::jsonb IS NULL THEN w.observed_at ELSE transaction_timestamp() END,
                state_since=CASE WHEN $5::jsonb IS NULL THEN w.state_since
                    WHEN w.state_since IS NOT NULL
                        AND w.last_observation->>'state' IS NOT DISTINCT FROM $5::jsonb->>'state'
                        AND w.last_observation->>'turn' IS NOT DISTINCT FROM $5::jsonb->>'turn'
                    THEN w.state_since ELSE transaction_timestamp() END,
                not_before=GREATEST(w.not_before,transaction_timestamp()+{after_read},transaction_timestamp()+$4::integer*interval '1 second'),
                recheck_at=CASE WHEN $3::integer IS NULL THEN NULL ELSE LEAST(CASE WHEN NOT $6::boolean OR w.timeout_at>transaction_timestamp() THEN w.timeout_at END,GREATEST(w.not_before,
                    transaction_timestamp()+COALESCE($4::integer,0)*interval '1 second',
                    CASE WHEN w.timeout_at<=transaction_timestamp() OR w.woken_at>=j.attempt_started_at THEN transaction_timestamp()+COALESCE({after_read},interval '0')
                         WHEN $7::boolean THEN w.started_at+$3::integer*interval '1 second'
                         ELSE transaction_timestamp()+$3::integer*interval '1 second' END)) END
             FROM {0}.jobs j WHERE w.run_id=$1 AND w.step=$2 AND j.run_id=w.run_id AND j.step=w.step",self.namespace,after_read=AFTER_READ),
            &[&id,&step,&recheck,&pause,&observation,&final_read,&detail.opening_interval.is_some()]).await?;
        if recheck.is_some() && !cancelled && changed != 1 {
            return Err(DispatchError::Unavailable);
        }
        let written = if let Some(payload) = delivered {
            self.apply_success(tx, id, step, payload, detail, cancel)
                .await?
        } else {
            let convert_to_ordinary_cancel =
                cancel == StepCancelIntent::AuthoredPending && !detail.uncertain;
            let state = if (cancelled || convert_to_ordinary_cancel) && !detail.uncertain {
                let definition = self.job_definition(id, &job.job)?;
                self.cancellation_outcome(tx, id, &definition)
                    .await?
                    .as_str()
            } else {
                state
            };
            tx.execute(
                &format!(
                    "UPDATE {}.runs
                     SET state=$2,
                         failure_code=$3,
                         failure_path=$4,
                         completed_at=CASE WHEN $2 IN ('cancelled','cancelled-after-effect','expired','failed') THEN transaction_timestamp() ELSE completed_at END,
                         state_since={},
                         cancel_requested=CASE WHEN $5 THEN true ELSE cancel_requested END,
                         authored_cancel_requested=CASE WHEN $5 THEN false ELSE authored_cancel_requested END,
                         authored_cancel_pending_step=CASE WHEN $5 THEN NULL ELSE authored_cancel_pending_step END
                     WHERE run_id=$1",
                    self.namespace,
                    Self::state_since("$2")
                ),
                &[
                    &id,
                    &state,
                    &detail.failure_code,
                    &detail.failure_path,
                    &convert_to_ordinary_cancel,
                ],
            )
            .await?;
            // An attempt that is followed by another is not an entry.
            if disposition != Disposition::RetryPending || state != "running" {
                self.note_undelivered(tx, id, step, &job.job, detail)
                    .await?;
            }
            state
        };
        if let Some(finding) = detail.revision_read {
            tx.execute(
                &format!(
                    "UPDATE {}.runs SET revision_finding=$2 WHERE run_id=$1",
                    self.namespace
                ),
                &[&id, &finding],
            )
            .await?;
        }
        // A wait that ended without a route cannot read again. Any other
        // undelivered failure stays recoverable, so its run is held instead.
        let ended = matches!(written, "expired" | "cancelled" | "cancelled-after-effect")
            || written == "failed" && detail.failure_code == Some("wait-timed-out");
        if ended && disposition != Disposition::Delivered {
            self.deadline_handover(tx, id, step, &job.job.snapshot)
                .await?;
        }
        let step_ended = !detail.recovery_hold
            && ((disposition == Disposition::Delivered && detail.recheck_seconds.is_none())
                || detail.failure_code == Some("wait-timed-out"));
        let ended = step_ended.then(|| history::wait_end(written, detail));
        let untold = self.end_waits(tx, id, step, ended).await?;
        if written != "running" {
            self.note_state(tx, id).await?;
        }
        self.settle_later(tx, (id, step, Some(job.lease_token)), written, untold)
            .await
    }
    /// A read that left a review wait open schedules the step again, as a
    /// fresh generation due at the wait's recheck time. Only a wait that
    /// still has its row is scheduled, so a cancelled, expired or ended wait
    /// stays delivered.
    async fn after_finished(
        &self,
        tx: &Transaction<'_>,
        job: &LeasedJob<Job>,
        disposition: Disposition,
    ) -> std::result::Result<(), DispatchError> {
        let (run, step) = (job.key.id(), job.key.part());
        // A run that is held keeps its step as it was before the claim, with
        // the attempt that sent nothing given back.
        let returned = tx
            .execute(
                &format!(
                    "UPDATE {}.jobs SET state='pending',attempt=GREATEST(attempt-1,0),next_attempt_at=transaction_timestamp(),
                        attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL,delivered_at=NULL,dead_lettered_at=NULL,
                        expired_at=NULL,failure_code=$4,updated_at=transaction_timestamp()
                     WHERE run_id=$1 AND step=$2 AND failure_code=$3",
                    self.namespace
                ),
                &[&run, &step, &DEFINITION_REFUSED, &job.job.failure_code],
            )
            .await?;
        if returned > 0 {
            return Ok(());
        }
        if disposition == Disposition::RetryPending {
            if job.job.repeat == Some(RepeatWindow::Product) {
                self.hold_cancelled_repeat(tx, run, step).await?;
            }
            if self.is_withdrawal(run, step, &job.job) {
                // The last attempt starts shortly before the run limit. After
                // it, the job is due at the limit, where it expires.
                tx.execute(
                    &format!(
                        "UPDATE {0}.jobs j SET next_attempt_at=LEAST(j.next_attempt_at,
                            CASE WHEN r.deadline_at-$3::integer*interval '1 second'>transaction_timestamp()
                                 THEN r.deadline_at-$3::integer*interval '1 second'
                                 ELSE GREATEST(r.deadline_at,transaction_timestamp()) END)
                         FROM {0}.runs r WHERE j.run_id=$1 AND j.step=$2 AND j.state='pending' AND r.run_id=j.run_id",
                        self.namespace
                    ),
                    &[&run, &step, &WITHDRAWAL_LAST_ATTEMPT_SECONDS],
                )
                .await?;
            }
            // A failed correction read still spends an attempt. Delay its
            // retry to the durable observation floor, otherwise a premature
            // claim would look like a successful poll and reset the budget.
            tx.execute(
                &format!(
                    "UPDATE {0}.jobs j SET next_attempt_at=GREATEST(j.next_attempt_at,w.not_before)
                 FROM {0}.completion_waits w WHERE j.run_id=$1 AND j.step=$2 AND j.state='pending'
                 AND w.run_id=j.run_id AND w.step=j.step AND w.wait_key='revision'",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await?;
            tx.execute(
                &format!(
                    "UPDATE {0}.jobs j
                     SET state='cancelled',
                         next_attempt_at=NULL,
                         updated_at=transaction_timestamp()
                     FROM {0}.runs r
                     WHERE j.run_id=$1
                       AND j.step=$2
                       AND r.run_id=j.run_id
                       AND j.state='pending'
                       AND NOT j.uncertain
                       AND r.cancel_requested
                       AND r.state IN ('cancelled','cancelled-after-effect')",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await?;
            return Ok(());
        }
        if disposition != Disposition::Delivered {
            return Ok(());
        }
        let rearmed = tx
            .execute(
                &format!(
                    "UPDATE {0}.jobs j SET generation=j.generation+1,state='pending',attempt=0,next_attempt_at=w.recheck_at,
                        attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL,delivered_at=NULL,dead_lettered_at=NULL,
                        expired_at=NULL,failure_code=NULL,failure_path=NULL,hold_detail=NULL,updated_at=transaction_timestamp()
                     FROM {0}.completion_waits w
                     WHERE j.run_id=$1 AND j.step=$2 AND w.run_id=j.run_id AND w.step=j.step
                       AND j.state='delivered' AND w.recheck_at IS NOT NULL",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await?;
        if rearmed > 0 {
            tx.execute(
                &format!(
                    "UPDATE {}.completion_waits SET recheck_at=NULL WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&run, &step],
            )
            .await?;
        }
        Ok(())
    }
    async fn write_transition(
        &self,
        tx: &Transaction<'_>,
        audit: &TransitionAudit<Job>,
    ) -> std::result::Result<(), DispatchError> {
        let cancellation = tx
            .query_one(
                &format!(
                    "SELECT cancel_requested,
                            authored_cancel_pending_step
                     FROM {}.runs
                     WHERE run_id=$1
                     FOR UPDATE",
                    self.namespace
                ),
                &[&audit.key.id()],
            )
            .await?;
        let cancel_requested: bool = cancellation.get(0);
        let authored_cancel_step: Option<String> = cancellation.get(1);
        // A lapse locks the job and reads the run without a lock. A cancel that
        // committed in between is not in its decision, which could then leave a
        // due step on a run that has ended. The next pass decides with it.
        if matches!(audit.transition, Transition::LeaseLapsed(_))
            && (cancel_requested != audit.record.cancel_requested
                || authored_cancel_step != audit.record.authored_cancel_pending_step)
        {
            return Err(DispatchError::Unavailable);
        }
        // Without its definition a cancelled run stays held here, because
        // Dispatch has yet to move the job. The sweep of held runs ends it.
        let unreadable = self.job_definition(audit.key.id(), &audit.record).is_err();
        if authored_cancel_step.as_deref() == Some(audit.key.part()) && !unreadable {
            let definition = self.job_definition(audit.key.id(), &audit.record)?;
            if self
                .route_authored_cancel(tx, audit.key.id(), audit.key.part(), &definition, false)
                .await?
            {
                return Ok(());
            }
        }
        // A withdrawal that reached the run limit without a confirmation ends
        // here. Its own failure code keeps saying that the outcome is unknown.
        // A cancel before anything was sent ends the run as cancelled instead.
        let unconfirmed = matches!(
            audit.transition,
            Transition::Expired {
                disposition: Disposition::Expired,
                ..
            } | Transition::LeaseLapsed(Disposition::Expired)
        ) && (audit.record.uncertain || !cancel_requested)
            && self.is_withdrawal(audit.key.id(), audit.key.part(), &audit.record);
        let uncertain = audit.record.uncertain && !unconfirmed;
        let convert_to_ordinary_cancel = !cancel_requested
            && authored_cancel_step.as_deref() == Some(audit.key.part())
            && !unreadable
            && !uncertain;
        let state = if unconfirmed {
            "expired"
        } else if matches!(audit.transition, Transition::Cancelled)
            || (cancel_requested || convert_to_ordinary_cancel) && !uncertain && !unreadable
        {
            let definition = self.job_definition(audit.key.id(), &audit.record)?;
            self.cancellation_outcome(tx, audit.key.id(), &definition)
                .await?
                .as_str()
        } else if matches!(
            audit.transition,
            Transition::LeaseLapsed(Disposition::RetryPending)
        ) && !cancel_requested
        {
            "running"
        } else if !uncertain && matches!(audit.transition, Transition::Expired { .. }) {
            "expired"
        } else {
            "attention"
        };
        // Dispatch expires a pending job only once its run deadline passed,
        // so the run records the code every other deadline path records. The
        // hold before the limit is the only one that comes earlier.
        let code = match audit.transition {
            _ if unconfirmed => WITHDRAWAL_UNCONFIRMED,
            Transition::Expired { .. } if audit.record.before_deadline => {
                near_limit::HELD_BEFORE_LIMIT
            }
            Transition::Expired { .. } => "deadline-reached",
            transition => transition.as_str(),
        };
        tx.execute(
            &format!(
                "UPDATE {}.jobs SET uncertain=$3,failure_code=$4,failure_path=NULL,hold_detail=NULL WHERE run_id=$1 AND step=$2",
                self.namespace
            ),
            &[&audit.key.id(), &audit.key.part(), &uncertain, &code],
        )
        .await?;
        tx.execute(
            &format!(
                "UPDATE {}.runs
                 SET state=$2,
                     failure_code=$3,
                     failure_path=NULL,
                     completed_at=CASE WHEN $2 IN ('cancelled','cancelled-after-effect','expired','failed') THEN transaction_timestamp() ELSE completed_at END,
                     state_since={},
                     cancel_requested=CASE WHEN $4 THEN true ELSE cancel_requested END,
                     authored_cancel_requested=CASE WHEN $4 THEN false ELSE authored_cancel_requested END,
                     authored_cancel_pending_step=CASE WHEN $4 THEN NULL ELSE authored_cancel_pending_step END
                 WHERE run_id=$1",
                self.namespace,
                Self::state_since("$2")
            ),
            &[&audit.key.id(), &state, &code, &convert_to_ordinary_cancel],
        )
        .await?;
        if matches!(state, "expired" | "cancelled" | "cancelled-after-effect") {
            self.deadline_handover(tx, audit.key.id(), audit.key.part(), &audit.record.snapshot)
                .await?;
        }
        let mut untold = self
            .end_waits(tx, audit.key.id(), audit.key.part(), None)
            .await?;
        if matches!(state, "running" | "attention") {
            untold.extend(
                self.reminders_in_doubt(tx, audit.key.id(), audit.key.part(), state)
                    .await?,
            );
        }
        // A withdrawal that goes on tells nothing here, as after each of its
        // unclear replies.
        if audit.record.uncertain && (state != "running" || audit.record.repeats_by_itself()) {
            self.note_lost(tx, audit.key.id(), audit.key.part(), code)
                .await?;
        }
        if state != "running" {
            self.note_state(tx, audit.key.id()).await?;
        }
        self.settle_later(tx, (audit.key.id(), audit.key.part(), None), state, untold)
            .await
    }
    async fn may_have_reached_receiver(
        &self,
        tx: &Transaction<'_>,
        key: &JobKey,
        _: i64,
        _: i16,
    ) -> std::result::Result<bool, DispatchError> {
        Ok(tx
            .query_one(
                &format!(
                    "SELECT uncertain FROM {}.jobs WHERE run_id=$1 AND step=$2",
                    self.namespace
                ),
                &[&key.id(), &key.part()],
            )
            .await?
            .get(0))
    }
    async fn record_attempt_audit(
        &self,
        job: &LeasedJob<Job>,
        audit: AttemptAudit<'_, Detail>,
        context: &Uuid,
    ) -> std::result::Result<(), DispatchError> {
        let (request, outcome) = match audit {
            AttemptAudit::Started => (true, "intent"),
            AttemptAudit::Finished { disposition, .. } => {
                self.settle(job.key.id(), job.key.part(), Some(job.lease_token), true);
                (false, disposition.as_str())
            }
            AttemptAudit::Interrupted { .. } => {
                self.settle(job.key.id(), job.key.part(), Some(job.lease_token), false);
                (false, "unknown")
            }
        };
        self.dispatch_audit(
            *context,
            "attempt",
            job.key.id(),
            job.key.part(),
            request,
            outcome,
        )
        .await
    }
    async fn begin_transition_audit(
        &self,
        audit: &TransitionAudit<Job>,
        context: &Uuid,
    ) -> std::result::Result<(), DispatchError> {
        self.dispatch_audit(
            *context,
            audit.transition.as_str(),
            audit.key.id(),
            audit.key.part(),
            true,
            "intent",
        )
        .await
    }
    async fn record_transition_audit(
        &self,
        audit: &TransitionAudit<Job>,
        outcome: TransitionOutcome,
        context: &Uuid,
    ) -> std::result::Result<(), DispatchError> {
        self.settle(
            audit.key.id(),
            audit.key.part(),
            None,
            outcome == TransitionOutcome::Committed,
        );
        self.dispatch_audit(
            *context,
            audit.transition.as_str(),
            audit.key.id(),
            audit.key.part(),
            false,
            match outcome {
                TransitionOutcome::Committed => "committed",
                TransitionOutcome::Refused => "refused",
                TransitionOutcome::Unfinished => "unknown",
            },
        )
        .await
    }
    async fn record_replay_audit(
        &self,
        audit: &ReplayAudit<Job>,
        context: &Uuid,
    ) -> std::result::Result<(), DispatchError> {
        use registry_platform_dispatch::postgres::ReplayOutcome;
        self.dispatch_audit(
            *context,
            "retry-same",
            audit.key.id(),
            audit.key.part(),
            audit.outcome == ReplayOutcome::Requested,
            match audit.outcome {
                ReplayOutcome::Requested => "intent",
                ReplayOutcome::Committed => "committed",
                ReplayOutcome::Refused => "refused",
                ReplayOutcome::Unfinished => "unknown",
            },
        )
        .await
    }
    fn operational_event(&self, _: DispatchEvent) {}
}

impl Store {
    /// Announce that a call of this attempt goes on over a change of the
    /// register. BReg lists the earlier revisions but records nothing about
    /// such a call, so only this journal can say so. A call that is sent again
    /// gets an entry of its own.
    async fn announce_register_change(
        &self,
        job: &LeasedJob<Job>,
        change: &RegisterChange,
    ) -> std::result::Result<(), &'static str> {
        let step = self.reference("step-v1", job.key.part());
        let record = serde_json::json!({
            "action": "register-change",
            "runRef": self.reference("run-v1", &job.key.id().to_string()),
            "stepRef": step,
            "attempt": job.attempt,
            "change": change,
        });
        self.security
            .audit
            .append(AuditEntry::request(
                AUDIT_SCHEMA,
                format!("{}:register-change:{step}", job.lease_token),
                record,
            ))
            .await
            .map_err(|_| AUDIT_UNAVAILABLE)
    }

    async fn dispatch_audit(
        &self,
        context: Uuid,
        action: &str,
        run: Uuid,
        step: &str,
        request: bool,
        outcome: &str,
    ) -> std::result::Result<(), DispatchError> {
        let record = serde_json::json!({"action":action,"runRef":self.reference("run-v1",&run.to_string()),"stepRef":self.reference("step-v1",step),"outcome":outcome});
        let correlation = format!("{context}:{action}:{}", self.reference("step-v1", step));
        let entry = if request {
            AuditEntry::request(AUDIT_SCHEMA, correlation, record)
        } else {
            AuditEntry::response(AUDIT_SCHEMA, correlation, record)
        };
        self.security
            .audit
            .append(entry)
            .await
            .map_err(|_| DispatchError::Unavailable)
    }
}

/// The driver configuration [`Store::open`] hands to the pool. Plaintext is
/// restricted to an explicit local connection, which then passes the shared
/// `loopback-plaintext` check and dials only the loopback addresses it
/// accepted, so the driver never resolves `localhost` again.
fn open_driver_config(
    database_url: &str,
    tls: bool,
    resolve: &registry_platform_config::HostResolver,
) -> Result<tokio_postgres::Config> {
    // A caller-supplied connector may implement a custom verifier, so this
    // low-level constructor cannot promise verify-full. The deployment path
    // builds its own hostname-verifying connector.
    let config =
        registry_platform_postgres::parse_database_url(database_url, false).map_err(|error| {
            CoordinatorError::new(error.code(), error.to_string()).suggest(error.suggested_action())
        })?;
    let local = !config.get_hosts().is_empty()
        && config.get_hosts().iter().all(|host| match host {
            // The spelling is checked here; the shared check below
            // resolves `localhost` once and pins its loopback answers.
            tokio_postgres::config::Host::Tcp(name) => {
                registry_platform_httputil::loopback::loopback_host(name).is_some()
            }
            #[cfg(unix)]
            tokio_postgres::config::Host::Unix(_) => true,
        });
    if !tls && !local || tls && config.get_ssl_mode() != tokio_postgres::config::SslMode::Require {
        return Err(refused("database-tls-required", "use verified TLS with sslmode=require for PostgreSQL; plaintext is restricted to an explicit local connection"));
    }
    if tls {
        return Ok(config);
    }
    registry_platform_postgres::loopback_postgres_connection(config, resolve).map_err(|error| {
        CoordinatorError::new(error.code(), error.to_string()).suggest(error.suggested_action())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_testing::MIGRATION_PIN_RULE;
    use sha2::{Digest, Sha256};

    /// A permit is good for the attempt that got it, and for a command only
    /// when the command is marked as sent.
    #[tokio::test]
    async fn a_permit_lets_only_the_marked_call_of_its_own_attempt_go() {
        use crate::protocol::{CallOutcome, Operation, ReadyCall};
        let own = Fence {
            id: Uuid::new_v4(),
            part: "send",
            generation: 2,
            attempt: 3,
            lease_token: Uuid::new_v4(),
        };
        let others = [
            Fence {
                id: Uuid::new_v4(),
                ..own
            },
            Fence {
                part: "other",
                ..own
            },
            Fence {
                generation: 1,
                ..own
            },
            Fence { attempt: 2, ..own },
            Fence {
                lease_token: Uuid::new_v4(),
                ..own
            },
        ];
        let (command, read) = (Operation::SubmitMessage, Operation::ReadRecord);
        let cases = others
            .into_iter()
            .map(|fence| (command, fence, true, false))
            .chain([
                (command, own, true, true),
                (command, own, false, false),
                (read, own, false, true),
                (read, others[0], false, false),
            ]);
        for (operation, fence, marked, goes) in cases {
            let mut sent = false;
            let call = ReadyCall::new(operation, std::time::Duration::ZERO, async {
                sent = true;
                CallOutcome::Success(Value::Null)
            });
            let permit = CallPermit {
                fence,
                marked,
                before: None,
                repeatable_until: None,
            };
            let outcome = call.send(permit, own).await;
            assert_eq!(sent, goes, "{operation:?} {fence:?} {marked}");
            assert!(match outcome {
                CallOutcome::Success(_) => goes,
                CallOutcome::Refused { code } => !goes && code == "protected-state-invalid",
                _ => false,
            });
        }
    }

    #[test]
    fn the_final_read_budget_includes_partial_service_intervals() {
        let start = Utc::now();
        for (milliseconds, expected) in [(0, 1), (1, 2), (30_000, 2), (30_500, 3), (60_000, 3)] {
            let cutoff = start + chrono::Duration::milliseconds(milliseconds);
            assert_eq!(observation_limit(start, cutoff, 30), expected);
        }
    }

    #[test]
    fn protected_review_identities_stay_out_of_workflow_outputs() {
        let original = br#"{"read":{"$reviewIds":"application data","revisionId":"1"}}"#;
        let mut stored: StoredOutputs = serde_json::from_slice(original).unwrap();
        assert!(stored.review_ids.used.is_empty() && stored.review_ids.latest.is_empty());
        assert_eq!(serde_json::to_vec(&stored).unwrap(), original);
        assert!(!crate::definition::valid_name("$reviewIds"));
        let id = Uuid::new_v4();
        stored
            .review_ids
            .used
            .entry("request-review".to_owned())
            .or_default()
            .insert(id);
        stored.review_ids.latest.insert(
            "request-review".to_owned(),
            crate::definition::LatestRequest {
                request_id: id,
                answered: false,
            },
        );
        let keys = StateKeys::new(1, BTreeMap::from([(1, [1; 32])]), [3; 32]).unwrap();
        stored
            .review_history
            .insert("await".into(), vec![serde_json::json!({"requestId":id})]);
        let sealed = keys.seal("db", "run", "outputs", "", &stored).unwrap();
        assert!(!sealed.to_string().contains(&id.to_string()));
        let restored: StoredOutputs = keys.open("db", "run", "outputs", "", &sealed).unwrap();
        assert!(restored.review_ids.used["request-review"].contains(&id));
        assert_eq!(restored.review_ids.open_request("request-review"), Some(id));
        assert_eq!(
            restored.review_history["await"][0]["requestId"],
            serde_json::json!(id)
        );
        assert_eq!(serde_json::to_vec(&restored.outputs).unwrap(), original);
    }

    #[test]
    fn a_draft_mark_preserves_the_original_prepared_command_for_replay() {
        let original = br#"{"request":{"connection":"registry","operation":"breg.submit-proposal/v1","input":{},"idempotencyKey":"same-command"},"preparation":[0,1,255]}"#;
        let command: FrozenCommand = serde_json::from_slice(original).unwrap();
        assert!(serde_json::to_vec(&command).unwrap() == original);

        let mut marked = serde_json::to_value(&command).unwrap();
        marked["draftAccepted"] = Value::Bool(true);
        let keys = StateKeys::new(1, BTreeMap::from([(1, [1; 32])]), [3; 32]).unwrap();
        let sealed = keys.seal("db", "run", "command", "call", &marked).unwrap();
        let replay: FrozenCommand = keys.open("db", "run", "command", "call", &sealed).unwrap();
        assert!(serde_json::to_value(&replay).unwrap() == marked);
        assert!(
            serde_json::to_vec(replay.request()).unwrap()
                == serde_json::to_vec(command.request()).unwrap()
        );
        assert!(replay.preparation() == command.preparation());
    }

    #[test]
    fn sealed_run_snapshot_keeps_the_pair_separate_from_user_json() {
        let keys = StateKeys::new(1, BTreeMap::from([(1, [1; 32])]), [3; 32]).unwrap();
        let pair = ActingForPair {
            issuer: "https://issuer.example.test".into(),
            subject: "verified-starter".into(),
            party: Uuid::from_u128(1),
            basis: ActingForBasis::Starter,
        };
        let text = r#"{"workflow":{"id":"example"}}"#;
        // A caller can supply exactly the same shape, but only in the input scope.
        let input = serde_json::json!([text, pair]);
        let sealed_input = keys.seal("db", "run", "input", "", &input).unwrap();
        let opened_input: Value = keys.open("db", "run", "input", "", &sealed_input).unwrap();
        assert!(opened_input == input);
        let Err(error) = keys.open::<RunSnapshot>("db", "run", "snapshot", "", &sealed_input)
        else {
            panic!("user input opened as a run snapshot");
        };
        assert_eq!(error.code, "protected-state-unavailable");
        for admitted in [None, Some(&pair)] {
            let snapshot = RunSnapshot::new(text.into(), admitted);
            if admitted.is_none() {
                assert_eq!(
                    serde_json::to_vec(&snapshot).unwrap(),
                    serde_json::to_vec(&text).unwrap()
                );
            }
            let sealed = keys.seal("db", "run", "snapshot", "", &snapshot).unwrap();
            let stored = sealed.to_string();
            for value in [&pair.issuer, &pair.subject, &pair.party.to_string()] {
                assert!(!stored.contains(value));
            }
            let opened: RunSnapshot = keys.open("db", "run", "snapshot", "", &sealed).unwrap();
            assert_eq!(&*opened, text);
            match (admitted, opened) {
                (None, RunSnapshot::Unpaired(_)) => {}
                (Some(expected), RunSnapshot::Paired(_, actual)) => {
                    assert!(&actual == expected);
                }
                _ => panic!("the sealed snapshot lost or invented a verified pair"),
            }
        }
    }

    #[test]
    fn changing_the_pair_changes_only_the_input_commitment() {
        let keys = StateKeys::new(1, BTreeMap::from([(1, [1; 32])]), [3; 32]).unwrap();
        let bytes = br#"{"company":"00000000-0000-4000-8000-000000000001"}"#;
        let input: Value = serde_json::from_slice(bytes).unwrap();
        let admit = |pair: Option<&ActingForPair>| {
            Store::admission_identity(&keys, "db", "flow", "owner", "key", &input, pair).unwrap()
        };

        let identity = keys.commitment("start", &[b"db", b"owner", b"flow", b"key"]);
        let (start, unpaired) = admit(None);
        assert_eq!(start, identity);
        assert_eq!(
            unpaired,
            keys.commitment("input", &[identity.as_bytes(), bytes])
        );

        let pair = ActingForPair {
            issuer: "issuer".into(),
            subject: "starter".into(),
            party: Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap(),
            basis: ActingForBasis::Starter,
        };
        let (start, digest) = admit(Some(&pair));
        assert_eq!(start, identity);
        assert_ne!(digest, unpaired);
        assert_eq!(admit(Some(&pair)), (start, digest.clone()));

        for other in [
            ActingForPair {
                issuer: "other-issuer".into(),
                ..pair.clone()
            },
            ActingForPair {
                subject: "other-starter".into(),
                ..pair.clone()
            },
            ActingForPair {
                party: Uuid::parse_str("00000000-0000-4000-8000-000000000002").unwrap(),
                ..pair.clone()
            },
            ActingForPair {
                basis: ActingForBasis::Context,
                ..pair
            },
        ] {
            let (retry, changed) = admit(Some(&other));
            assert_eq!(retry, identity);
            assert_ne!(changed, digest);
        }
    }

    #[test]
    fn the_public_constructor_pins_localhost_and_refuses_what_the_deployment_path_refuses() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let fixed = |name: &str| -> std::io::Result<Vec<IpAddr>> {
            assert_eq!(name, "localhost");
            Ok(vec![
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ])
        };
        let pinned =
            open_driver_config("postgresql://app@localhost:5433/coordinator", false, &fixed)
                .unwrap();
        assert!(pinned.get_hosts().is_empty());
        assert_eq!(
            pinned.get_hostaddrs(),
            &[
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
        assert_eq!(pinned.get_ports(), &[5433, 5433]);

        let elsewhere = |_: &str| -> std::io::Result<Vec<IpAddr>> {
            Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))])
        };
        for (url, resolve, code) in [
            (
                "postgresql://app@localhost:5433/coordinator",
                &elsewhere as &registry_platform_config::HostResolver,
                "platform.database.transport-host-mismatch",
            ),
            (
                "host=localhost hostaddr=10.0.0.5 user=app dbname=coordinator",
                &fixed,
                "platform.database.transport-host-mismatch",
            ),
            (
                "host=[::1] user=app dbname=coordinator",
                &fixed,
                "platform.database.bracketed-host",
            ),
            (
                "postgresql://app@db.example.com/coordinator",
                &fixed,
                "database-tls-required",
            ),
        ] {
            let error = open_driver_config(url, false, resolve).unwrap_err();
            assert_eq!(error.code, code, "{url}");
        }
    }

    #[test]
    fn an_uncertain_mutation_with_a_read_receipt_is_sent_to_reconcile() {
        use crate::protocol::Operation;
        let held = unknown_retry_refusal(Operation::RequestDisbursement)
            .expect("a held disbursement cannot replay its command");
        assert_eq!(held.code, "mutation-uncertain");
        assert!(held.message.contains("reconcile"), "{held:?}");
        assert!(!held.message.contains("inspect or cancel"), "{held:?}");
        let unkeyed =
            unknown_retry_refusal(Operation::ReleaseHold).expect("an unkeyed release is held");
        assert!(unkeyed.message.contains("inspect or cancel"), "{unkeyed:?}");
        assert_eq!(
            unknown_retry_refusal(Operation::EvaluateDecision)
                .expect("an evaluation is held")
                .code,
            "evaluation-uncertain"
        );
        assert!(unknown_retry_refusal(Operation::RecordProviderConfirmation).is_none());
    }

    /// Pin every statement that initializes the protected state, including the
    /// shared dispatch table, office work, and the activation ledger.
    #[test]
    fn protected_state_schema_is_pinned() {
        let ddl = schema_statements("coordinator_pin").expect("a valid namespace");
        let digest = hex::encode(Sha256::digest(ddl.join("\n")));
        assert_eq!(
            (SCHEMA_VERSION, digest.as_str()),
            (
                13,
                "8f2b91489b21216fcef58d8efdabcee45ef0d90c28ceb28341c022b9d4487309"
            ),
            "{MIGRATION_PIN_RULE}"
        );
    }

    #[tokio::test]
    async fn the_journal_reader_accepts_only_the_current_recovery_record() {
        use crate::reason::{CoordinatorReason, CoordinatorReasonCode, OperatorReference};
        use registry_platform_audit::{AuditDestination, AuditEntry, AuditPhase, FileDestination};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let v1_line = serde_json::json!({
            "schema": "registry-coordinator/audit/v1",
            "eventId": "00000000-0000-4000-8000-000000000001",
            "time": "2026-12-01T00:00:00Z",
            "phase": "request",
            "posture": "production",
            "correlation": "corr-v1",
            "record": {
                "action": "cancel",
                "actorRef": "actor-hash",
                "runRef": "run-hash",
                "reasonRef": "legacy-reason-hash"
            }
        });
        std::fs::write(&path, format!("{v1_line}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let destination = AuditDestination::File(FileDestination::new(&path).unwrap());
        let writer = AuditWriter::open(destination, registry_platform_config::Posture::Production)
            .await
            .unwrap();
        let mut record = serde_json::json!({
            "action": "cancel",
            "actorRef": "actor-hash",
            "runRef": "run-hash",
        });
        CoordinatorReason {
            reason_code: CoordinatorReasonCode::RequestWithdrawn,
            operator_reference: Some(OperatorReference::parse("INC-1482").unwrap()),
        }
        .name_in(&mut record);
        writer
            .append(AuditEntry::request(AUDIT_SCHEMA, "corr-v2", record))
            .await
            .unwrap();
        drop(writer);

        let content = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);

        assert!(parse_audit_entry(lines[0].as_bytes())
            .is_err_and(|error| error.code == "audit-unavailable"));
        assert_eq!(lines[0], v1_line.to_string());

        let second = parse_audit_entry(lines[1].as_bytes()).unwrap();
        assert_eq!(second.schema, AUDIT_SCHEMA);
        assert_eq!(second.phase, AuditPhase::Request);
        assert_eq!(second.record["reasonCode"], "request-withdrawn");
        assert_eq!(second.record["operatorReference"], "INC-1482");
        assert!(second.record.get("reasonRef").is_none());

        let unknown_schema = serde_json::json!({
            "schema": "registry-coordinator/audit/v99",
            "eventId": "00000000-0000-4000-8000-000000000002",
            "time": "2026-12-01T00:00:00Z",
            "phase": "request",
            "correlation": "corr-v99",
            "record": {}
        });
        assert!(parse_audit_entry(unknown_schema.to_string().as_bytes()).is_err());
    }

    fn job(pure: bool) -> Job {
        Job {
            snapshot: Value::Null,
            input: Value::Null,
            outputs: Value::Null,
            deadline_at: DateTime::from_timestamp(1_800_000_000, 0).expect("fixed instant"),
            binding_digest: String::new(),
            command: None,
            uncertain: false,
            receipt_expired: false,
            before_deadline: true,
            pure,
            start_identity: String::new(),
            cancel_requested: false,
            restore_hold: false,
            owner_hash: String::new(),
            restore_review_required: false,
            authored_cancel_requested: false,
            authored_cancel_pending_step: None,
            service_deadline_at: None,
            failure_code: None,
            connection: None,
            pausable: None,
            let_go: Arc::default(),
            heard: Arc::default(),
            attempt_timeout: ATTEMPT_TIMEOUT,
            repeat: None,
            product_repeat_until: None,
        }
    }

    #[test]
    fn a_command_in_doubt_goes_again_only_after_the_first_request_had_its_time() {
        for (attempt, uncertain, hours, pause) in [
            (16, true, Some(24), 30),
            (126, true, Some(24), 126),
            (16, false, Some(24), 1),
            (16, true, None, 1),
        ] {
            let job = Job {
                attempt_timeout: Duration::from_secs(attempt),
                uncertain,
                repeat: hours.map(RepeatWindow::Declared),
                ..job(false)
            };
            let RetrySchedule::Backoff(backoff) = policy(&job, UncertainOutcome::Hold).retry else {
                panic!("calls back off");
            };
            assert_eq!(backoff.initial, Duration::from_secs(pause), "{attempt}");
            assert_eq!(backoff.maximum, RETRY_MAXIMUM_DELAY);
        }
    }

    #[test]
    fn call_retries_back_off_exponentially_inside_the_run_deadline() {
        let call = policy(&job(false), UncertainOutcome::Hold);
        assert_eq!(call.maximum_attempts, 10);
        assert_eq!(
            call.expires_at,
            Some(SystemTime::from(job(false).deadline_at)),
            "no retry may be scheduled at or after the run deadline"
        );
        assert_eq!(policy(&job(true), UncertainOutcome::Hold).expires_at, None);
        // Equal jitter keeps each delay between half its base and the whole
        // base. The sample is the only varying input, so a fixed sample gives
        // a fixed delay.
        for (attempt, base) in [
            (1, 1_000),
            (2, 2_000),
            (3, 4_000),
            (4, 8_000),
            (5, 16_000),
            (6, 32_000),
            (7, 64_000),
            (8, 128_000),
            (9, 256_000),
        ] {
            let delay = |sample| call.retry.delay_after(attempt, None, sample).unwrap();
            assert_eq!(delay(0), base / 2, "attempt {attempt} shortest delay");
            assert_eq!(
                delay(base as u64 / 2),
                base,
                "attempt {attempt} longest delay"
            );
            assert_eq!(delay(7), delay(7));
        }
    }

    #[test]
    fn a_retry_after_hint_is_a_floor_bounded_by_the_longest_delay() {
        let retry = policy(&job(false), UncertainOutcome::Hold).retry;
        let delay = |hint: u64| {
            retry
                .delay_after(1, Some(Duration::from_secs(hint)), 0)
                .unwrap()
        };
        assert_eq!(delay(30), 30_000, "a longer hint delays the retry");
        assert_eq!(delay(0), 500, "a shorter hint never hastens it");
        assert_eq!(
            delay(86_400),
            300_000,
            "a hint beyond five minutes is bounded"
        );
    }

    #[test]
    fn admitted_run_status_matches_fresh_insert_shape_and_step_label() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("workflow.yaml"),
            r#"apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project:
  id: fresh-status-check
  version: "1"
  label: Check a fresh status
workflow:
  deadlineSeconds: 3600
  input:
    type: object
    additionalProperties: false
  start: complete
  outcomes:
    done:
      type: "null"
  steps:
    complete:
      type: finish
      label: Complete immediately
      outcome: done
"#,
        )
        .unwrap();
        let definition = Definition::load(dir.path()).unwrap();
        let snapshot = definition.snapshot().unwrap();
        let run_id = Uuid::new_v4();
        let admitted_at = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let deadline_at = DateTime::from_timestamp(1_800_003_600, 0).unwrap();
        let status = admitted_run_status(
            run_id,
            &definition,
            "sha256:binding",
            admitted_at,
            deadline_at,
            Some(admitted_at),
        );
        assert_eq!(status.run_id, run_id);
        assert_eq!(status.workflow, "fresh-status-check");
        assert_eq!(
            status.workflow_label.as_deref(),
            Some("Check a fresh status")
        );
        assert_eq!(status.workflow_revision, definition.digest);
        assert_eq!(status.binding_digest, "sha256:binding");
        assert_eq!(status.step, "complete");
        assert_eq!(
            status.step_label,
            crate::definition::step_label(
                &crate::definition::snapshot_summary(&snapshot, None)
                    .unwrap()
                    .steps,
                "complete"
            )
        );
        assert_eq!(status.step_label.as_deref(), Some("Complete immediately"));
        assert_eq!(status.state, "running");
        assert_eq!(status.outcome, None);
        assert_eq!(status.output, None);
        assert_eq!(status.failure_code, None);
        assert_eq!(status.failure_path, None);
        assert_eq!(status.admitted_at, admitted_at);
        assert_eq!(status.deadline_at, deadline_at);
        assert_eq!(status.next_due_at, Some(admitted_at));
        assert!(!status.uncertain);
        assert!(!status.restore_review_required);
        assert!(!status.cancel_requested);
        assert!(!status.authored_cancel_requested);
    }

    #[test]
    fn live_runs_predicate_matches_non_terminal_or_restore_review_truth_table() {
        for state in [
            "running",
            "attention",
            "finished",
            "cancelled",
            "cancelled-after-effect",
            "expired",
            "failed",
        ] {
            for delivered_current in [false, true] {
                for active_or_uncertain_job in [false, true] {
                    for restore_review in [false, true] {
                        let terminal = (matches!(
                            state,
                            "finished" | "cancelled" | "cancelled-after-effect" | "expired"
                        ) || (state == "failed" && delivered_current))
                            && !active_or_uncertain_job;
                        let original = !terminal || restore_review;
                        let rewritten = restore_review
                            || !matches!(
                                state,
                                "finished"
                                    | "cancelled"
                                    | "cancelled-after-effect"
                                    | "expired"
                                    | "failed"
                            )
                            || (state == "failed" && !delivered_current)
                            || active_or_uncertain_job;
                        assert_eq!(
                            rewritten, original,
                            "mismatch for state={state} delivered={delivered_current} active={active_or_uncertain_job} restore={restore_review}"
                        );
                    }
                }
            }
        }
    }
}
