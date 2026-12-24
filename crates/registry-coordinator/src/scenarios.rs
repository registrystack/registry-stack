// SPDX-License-Identifier: Apache-2.0
//! Bounded offline scenarios over the exact workflow graph and pure mappings.

use crate::{
    authoring::{self, CandidateBpmn, CandidateInputs},
    contracts::{OperationContract, Violation},
    definition::{class, parse_timestamp, CompletionKind, CompletionReference, Definition, Step},
    error::RefusalDetail,
    operations::MINIMUM_OBSERVATION_INTERVAL_SECONDS,
    protocol::{CallRequest, DeclaredRefusal},
    CoordinatorError, Result,
};
use chrono::{DateTime, Utc};
use registry_platform_config::AuthoredExpressions;
use registry_platform_yaml::{
    lookalike_local_id_pairs, ApiVersion, BoundedU32, Diagnostic, Document, EnvelopeRule, Expect,
    ExternalId, ForeignValue, FormatSpec, Invalid, LocalId, NodeValue, Reader, Report,
    RetiredApiVersion, Severity, Source,
};
use registry_review_protocol::{
    ReviewCancelResponse, ReviewCreateRequest, ReviewRequestAccepted, ReviewResult,
    ReviewResultStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    io::Read as _,
    path::Path,
};

pub const API_VERSION: &str = "id.registrystack.org/formats/coordinator/fixture/v1";
pub const KIND: &str = "CoordinatorFixture";
pub const SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/coordinator/fixture/fixture.v1.schema.json";
/// The project directory holding authored offline fixture files.
pub const FIXTURES_DIR: &str = "fixtures";
/// The sentinel file name a case refusal carries before it is placed in its fixture document.
const SCENARIOS_FILE: &str = "fixture.yaml";
/// The most fixture files one project may declare.
pub const MAX_FIXTURES_PER_PROJECT: usize = 64;
/// The most directory entries scanned inside a `fixtures/` directory.
pub(crate) const MAX_FIXTURES_DIR_ENTRIES: usize = 1024;
/// The most synthetic replies one call step may declare. The `replies` field
/// documentation states the same number.
pub(crate) const MAX_REPLIES_PER_STEP: usize = 8;
pub(crate) const FORMAT: FormatSpec<'static> = FormatSpec {
    kind: KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: "id.registrystack.org/formats/coordinator/fixture/v1alpha1",
            replacement: "Set apiVersion to id.registrystack.org/formats/coordinator/fixture/v1.",
        }],
    },
    removed_keys: &[],
};

/// The offline schedule opens a review with an immediate read. A reminder
/// requires a fresh pending result and reserves another interval before the
/// next read. A live connection can require a longer interval.
pub(crate) fn reminder_read(after: u32) -> u32 {
    after.max(MINIMUM_OBSERVATION_INTERVAL_SECONDS)
}

/// Earliest result read following the opening or reminder observation.
pub(crate) fn next_review_read(reminder: Option<u32>) -> u64 {
    u64::from(reminder.map_or(0, reminder_read)) + u64::from(MINIMUM_OBSERVATION_INTERVAL_SECONDS)
}

// The authored format is separate from the stable offline execution types.
/// One offline fixture for a workflow: runs the workflow from a start input or event
/// against synthetic product replies on a virtual clock, and states where the
/// run must end. `coordinatorctl test` runs every fixture under `fixtures/`;
/// no product is contacted.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CoordinatorFixture {
    /// The fixture name test reports, unique across the project's fixtures.
    id: LocalId,
    /// The RFC 3339 instant the run is admitted; the virtual clock starts
    /// here and moves only to the instants waits select.
    #[cfg_attr(feature = "schema", schemars(extend("format" = "date-time")))]
    admitted_at: String,
    /// The start input, which must satisfy the workflow input schema. Omit when using source.
    input: Option<ForeignValue>,
    /// Project the start input from a synthetic product event instead of supplying input.
    source: Option<FixtureSource>,
    /// The synthetic replies each call receives, by step, in the order its
    /// visits and recovery attempts consume them, from 1 to 8 per step.
    /// For a bounded poll, supply only an opening failure here. Put every
    /// successful read in the wait's responses. Use {} if no replies remain.
    /// For a conditional reminder use the wait step's name and supply one
    /// Messaging reply per submission. Its result never stops the review.
    #[cfg_attr(feature = "schema", schemars(schema_with = "replies_schema"))]
    replies: BTreeMap<LocalId, Vec<AuthoredReply>>,
    /// The operator recovery each call step receives after a retryable or
    /// uncertain reply, by step, so the step consumes its next reply.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "recovery_schema"))]
    recovery: BTreeMap<LocalId, Recovery>,
    /// The observations, event, timeout or cancellation for each wait the run reaches.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "waits_schema"))]
    waits: BTreeMap<LocalId, AuthoredWait>,
    /// Where the run must stop.
    expect: AuthoredExpectation,
    /// Samples kept for activities that the expected path does not reach.
    /// The run never uses them as replies, evidence or coverage.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 64)))]
    comparison_reads: Option<Vec<ComparisonRead>>,
}

/// One activity's synthetic request and result, kept only for comparison.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[expect(dead_code, reason = "a run must never read a comparison sample")]
struct ComparisonRead {
    /// An activity that is not in expect.path.
    id: LocalId,
    /// The fields the activity would send.
    #[cfg_attr(feature = "schema", schemars(schema_with = "sample_schema"))]
    query: BTreeMap<ExternalId, String>,
    /// The result the sample shows.
    result: LocalId,
    /// The information the activity would supply.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "sample_schema"))]
    output: Option<BTreeMap<ExternalId, String>>,
    /// The request fields as a provider returned them, when they differ.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "sample_schema"))]
    echo: Option<BTreeMap<ExternalId, String>>,
    /// Pending readings before the result.
    #[serde(default)]
    pending: Option<BoundedU32<0, 127>>,
    /// Provider codes behind a finding, by observation.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "sample_schema"))]
    observations: Option<BTreeMap<ExternalId, String>>,
    /// The status an office records, and when.
    #[serde(default)]
    response: Option<ComparisonResponse>,
    /// Predicted outcome of the office reminder, if this route were taken.
    #[serde(default)]
    reminder: Option<ReminderStatus>,
}

/// The most seconds a run can take: a limit of ten calendar years, with the
/// days that a late start and a clock change can add.
pub(crate) const MAXIMUM_ELAPSED_SECONDS: u32 = 315_792_000;

/// A status that an office records some time after the request.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[expect(dead_code, reason = "a run must never read a comparison sample")]
struct ComparisonResponse {
    /// The recorded status.
    status: LocalId,
    /// Seconds between the request and the recorded status.
    after_seconds: BoundedU32<1, 31_536_000>,
}

/// Control characters and the two Unicode separators, which YAML folds as line
/// breaks. A sample with one would not read back as written.
pub(crate) fn unsafe_in_line(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

impl ComparisonRead {
    fn valid(&self) -> bool {
        [
            Some(&self.query),
            self.output.as_ref(),
            self.echo.as_ref(),
            self.observations.as_ref(),
        ]
        .into_iter()
        .flatten()
        .all(|fields| {
            (1..=64).contains(&fields.len())
                && fields.values().all(|value| {
                    !value.trim().is_empty()
                        && value.len() <= 256
                        && !value.chars().any(unsafe_in_line)
                })
        })
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct FixtureSource {
    /// One of this workflow's eventTriggers.
    trigger: LocalId,
    /// A complete synthetic product event envelope. No signature or delivery keys are needed.
    event: ForeignValue,
    /// Synthetic fields retained from other installed starts for comparison.
    /// Only the selected event above is projected or counted as evidence.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "comparison_events_schema"))]
    comparison_events: Option<BTreeMap<ExternalId, BTreeMap<ExternalId, String>>>,
}

pub(crate) fn sample_pointer(path: &str) -> bool {
    if path.len() > 512 {
        return false;
    }
    matches!(
        path,
        "/subject/recordReference" | "/subject/proposalReference"
    ) || path
        .strip_prefix("/data/")
        .is_some_and(|parts| parts.split('/').all(crate::definition::valid_field_name))
}

#[derive(Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
enum AuthoredReply {
    /// The call completed and returned `value`. An `external.command/v1`
    /// step takes a `response` reply instead.
    Success {
        /// For a repeated BReg revision read, simulate an observation delayed
        /// until this RFC 3339 instant. The original run deadline still wins.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(with = "String", extend("format" = "date-time")))]
        at: Option<DateTime<Utc>>,
        /// The output the call returns, which must satisfy the operation's
        /// output contract.
        value: ForeignValue,
    },
    /// The call failed after its automatic retries; the run stops as
    /// retryable, or as uncertain after an earlier uncertain reply, unless a
    /// recovery consumes another reply. A step with `onFailure` takes that
    /// edge instead when the code is an availability category and no earlier
    /// reply was uncertain, as the runtime does once those retries are
    /// exhausted.
    Retryable {
        /// The code the reply carries, such as credential-unavailable.
        code: LocalId,
    },
    /// The product refused the call; the run stops as refused, or as
    /// uncertain after an earlier uncertain reply.
    Refused {
        /// The code the reply carries, such as product-not-found.
        code: LocalId,
    },
    /// The product returned a package-declared, no-effect business refusal.
    /// A supported call takes its `onDeclaredRefusal` edge when it has one;
    /// otherwise the run stops as refused. An `external.command/v1` step
    /// takes a `response` reply instead, which its interpretation Transform
    /// may turn into a declared refusal.
    DeclaredRefusal {
        /// The validated refusal code the package declares.
        refusal_code: RefusalCode,
    },
    /// The call's effect is unknown; the run stops as uncertain unless a
    /// recovery consumes another reply.
    Uncertain {
        /// The code the reply carries, such as transport-uncertain.
        code: LocalId,
    },
    /// The provider answered an `external.command/v1` call with `value`. The
    /// operation's pinned interpretation Transform turns it into an accepted
    /// result, a declared refusal or an uncertain outcome, as it would at run
    /// time. The status must be one the worker hands to that Transform: a
    /// redirect, a 429 or a 5xx never reaches it, so a fixture models those
    /// with an `uncertain` or `retryable` reply.
    Response {
        /// The complete `{status, body}` response, which must satisfy the
        /// operation's declared response schema.
        value: ForeignValue,
    },
    /// The product's receipt for the call expired, so the original command
    /// cannot be confirmed; the run stops as uncertain and no later reply is
    /// consumed.
    ReceiptExpired {},
}
registry_platform_yaml::tagged_union!(AuthoredReply);

/// One package-declared refusal code, kept in the same bounded shape as the
/// protocol value without admitting an arbitrary product problem document.
struct RefusalCode(String);

impl std::fmt::Debug for RefusalCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RefusalCode(<undisclosed>)")
    }
}

impl<'de> Deserialize<'de> for RefusalCode {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        DeclaredRefusal::new(&text).map(|_| Self(text)).ok_or_else(|| {
            Invalid::expected(
                "a non-empty declared refusal code of at most 128 characters without control characters",
                "Write the package-declared refusal code exactly, without control characters.",
            )
            .into_error()
        })
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for RefusalCode {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "DeclaredRefusalCode".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "pattern": "^[^\\u0000-\\u001F\\u007F-\\u009F]+$",
        })
    }
}

#[derive(Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
enum AuthoredWait {
    /// The event is available to an authoritative read.
    Event {
        /// The result is available by this RFC 3339 instant. Defaults to the
        /// wait start or, for a completedAt cutoff, the decision instant.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(with = "String", extend("format" = "date-time")))]
        at: Option<DateTime<Utc>>,
        /// Simulate an outage until this RFC 3339 instant at or after timeout.
        /// The final read can see a result available by then. Neither the
        /// decision cutoff nor the absolute run deadline moves.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(with = "String", extend("format" = "date-time")))]
        final_read_at: Option<DateTime<Utc>>,
        /// The event, which must satisfy the step's event contract. A review
        /// result must also be one the review protocol accepts, for the
        /// request identifier, subject, policy and submission digest the
        /// request step accepted.
        value: ForeignValue,
    },
    /// The host interprets each successful external read once under the
    /// completion's named Transform, starting with the opening read.
    Observations {
        /// For a report requiring a final read, delay the last response to
        /// this RFC 3339 instant at or after timeout and the next permitted
        /// read. Supply a separate opening response. The run deadline still wins.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(with = "String", extend("format" = "date-time")))]
        final_read_at: Option<DateTime<Utc>>,
        /// One to 128 responses, beginning with the opening read and ending
        /// when the wait settles or runs out of time. A report that a
        /// correction reads again lists `visits` instead.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
        responses: Option<Vec<ForeignValue>>,
        /// The responses of each successive visit to a report that a
        /// correction reads again. Supply either `visits` or `responses`.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 8)))]
        visits: Option<Vec<Vec<ForeignValue>>>,
    },
    /// No event arrives: the clock moves by the step's `timeoutSeconds`, and
    /// the run continues at its `onTimeout`, or stops as `timed-out` when the
    /// step has none. An earlier service deadline takes `onDeadline`. The
    /// hard run deadline stops the run as `deadline-exceeded`.
    Timeout {},
    /// An authorized caller cancels the run while this wait is durably
    /// parked. The run continues at `onCancel`, or stops as `cancelled` when
    /// the step has none.
    Cancel {
        /// For a bounded poll only, supply the opening response and any
        /// later reads through the pending observation just before cancellation.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
        responses: Option<Vec<ForeignValue>>,
    },
    /// The result of each successive review on a correction route.
    Events {
        /// One to eight results in the order of the accepted review requests.
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 8)))]
        values: Vec<ForeignValue>,
    },
}
registry_platform_yaml::tagged_union!(AuthoredWait);

/// Where the run must stop. Omitted members are not checked.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct AuthoredExpectation {
    /// Exact workflow input expected before the first step. Omit to leave it unchecked.
    input: Option<ForeignValue>,
    /// Each mapped external GET in visit order, excluding retries and polls.
    /// An empty list expects none. Omit to leave reads unchecked.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = 64)))]
    reads: Option<Vec<ExpectedRequest>>,
    /// Each Messaging request on the main route in visit order, and the notice
    /// of each correction, excluding retries and conditional reminders. An
    /// empty list expects no messages.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = 64)))]
    messages: Option<Vec<ExpectedRequest>>,
    /// Each step visit in order. A correction after a review may revisit a step.
    #[cfg_attr(feature = "schema", schemars(schema_with = "visit_path_schema"))]
    path: Vec<LocalId>,
    /// The state the run stops in.
    state: ExpectedState,
    /// The outcome the run finishes with, or `{type: none}` for a run that
    /// finishes without one. Omit it to leave the outcome unchecked.
    #[serde(default)]
    outcome: Option<ExpectedOutcome>,
    /// The output the run finishes with. Omit it to leave the output
    /// unchecked.
    #[serde(default)]
    output: Option<ForeignValue>,
    /// The virtual seconds from admission to where the run stops. Omit it to
    /// leave the time unchecked.
    #[serde(default)]
    workflow_elapsed_seconds: Option<BoundedU32<0, MAXIMUM_ELAPSED_SECONDS>>,
    /// Conditional submissions in order. An empty list checks that none
    /// occurred. Omit to leave reminder submissions unchecked.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = 64)))]
    reminders: Option<Vec<ExpectedReminder>>,
    /// The office receiving outstanding work at the finish or run deadline.
    #[serde(default)]
    follow_up: Option<LocalId>,
    /// Set to true to require that no office receives follow-up work. Omit followUp.
    #[serde(default)]
    follow_up_absent: Option<bool>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExpectedRequest {
    /// The step that prepares the request, or the wait that sends the notice of a correction.
    pub step: LocalId,
    /// The logical connection selected for this visit.
    pub connection: LocalId,
    /// The complete input prepared for the receiving service.
    pub input: ForeignValue,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExpectedReminder {
    /// The wait with the conditional reminder, or with the notice of a correction.
    pub step: LocalId,
    /// The visit to the wait, counting from one, including visits without a reminder.
    pub visit: BoundedU32<1, 64>,
    /// Virtual seconds from run admission to the reminder submission.
    pub elapsed_seconds: BoundedU32<1, MAXIMUM_ELAPSED_SECONDS>,
    /// Result of submitting the message, independent of the review outcome.
    pub status: ReminderStatus,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReminderStatus {
    Accepted,
    Refused,
    Retryable,
    Uncertain,
}

/// A state a fixture run stops in: `completed` (a finish step ran),
/// `refused`, `retryable`, `uncertain`, `cancelled` (a waiting run was
/// cancelled), `timed-out` (a wait's timeout passed
/// and the wait has no `onTimeout`), or `deadline-exceeded` (the workflow
/// deadline passed first).
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
enum ExpectedState {
    Completed,
    Refused,
    Retryable,
    Uncertain,
    Cancelled,
    TimedOut,
    DeadlineExceeded,
}

impl ExpectedState {
    fn name(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Refused => "refused",
            Self::Retryable => "retryable",
            Self::Uncertain => "uncertain",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed-out",
            Self::DeadlineExceeded => "deadline-exceeded",
        }
    }
}

#[derive(Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
enum ExpectedOutcome {
    /// The run finishes with the outcome `value` names.
    Named {
        /// The outcome, declared under the workflow's `outcomes`.
        value: LocalId,
    },
    /// The run stops without an outcome.
    None {},
}
registry_platform_yaml::tagged_union!(ExpectedOutcome);

const MAX_SCENARIO_BYTES: u64 = 1_048_576;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScenarioDocument {
    pub cases: Vec<Scenario>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    pub admitted_at: DateTime<Utc>,
    /// Direct start input only. Use start_input to resolve an event start.
    pub input: Value,
    #[serde(skip)]
    source: Option<FixtureSource>,
    pub replies: BTreeMap<String, Vec<Reply>>,
    #[serde(default)]
    pub recovery: BTreeMap<String, Recovery>,
    #[serde(default)]
    pub waits: BTreeMap<String, Wait>,
    pub expect: Expectation,
}

/// An operator recovery: `retry-same` sends the same frozen command again
/// after a retryable reply, or after an uncertain one where the operation
/// allows it; `reconcile` reads the product's receipt for an uncertain
/// command, for operations that keep one.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Recovery {
    RetrySame,
    Reconcile,
}

#[derive(Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Reply {
    Observed {
        at: DateTime<Utc>,
        success: Value,
    },
    Success {
        success: Value,
    },
    Retryable {
        retryable: String,
    },
    Refused {
        refused: String,
    },
    DeclaredRefusal {
        #[serde(rename = "declaredRefusal")]
        declared_refusal: String,
    },
    Uncertain {
        uncertain: String,
    },
    ReceiptExpired {
        #[serde(rename = "receiptExpired")]
        receipt_expired: bool,
    },
    Response {
        response: Value,
    },
}

/// What a wait-for step receives, including the opening read of a bounded poll.
#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Wait {
    Event {
        value: Value,
    },
    Timed {
        at: Option<DateTime<Utc>>,
        #[serde(rename = "finalReadAt")]
        final_read_at: Option<DateTime<Utc>>,
        value: Value,
    },
    Events {
        values: Vec<Value>,
    },
    Observations {
        responses: Vec<Value>,
    },
    /// One list of observations for each visit to a repeated report wait.
    RepeatedObservations {
        visits: Vec<Vec<Value>>,
    },
    TimedObservations {
        #[serde(rename = "finalReadAt")]
        final_read_at: DateTime<Utc>,
        responses: Vec<Value>,
    },
    CancelAfterPending {
        responses: Vec<Value>,
    },
    Timeout,
    Cancel,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Expectation {
    pub input: Option<Value>,
    pub reads: Option<Vec<ExpectedRequest>>,
    pub messages: Option<Vec<ExpectedRequest>>,
    pub path: Vec<String>,
    pub state: String,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(skip)]
    /// Authored omission means not checked; explicit `none` checks absence.
    pub skip_outcome_check: bool,
    #[serde(default)]
    pub output: Option<Value>,
    #[serde(default)]
    pub elapsed_seconds: Option<i64>,
    #[serde(default)]
    pub reminders: Option<Vec<ExpectedReminder>>,
    #[serde(default)]
    pub follow_up: Option<String>,
    /// A fixture can explicitly require absence. Omission leaves it unchecked.
    #[serde(skip)]
    pub follow_up_absent: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReminderReport {
    pub step: String,
    pub visit: usize,
    pub elapsed_seconds: i64,
    pub status: ReminderStatus,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScenarioReport {
    pub name: String,
    pub path: Vec<String>,
    pub state: String,
    pub outcome: Option<String>,
    pub output: Option<Value>,
    pub elapsed_seconds: i64,
    pub call_attempts: BTreeMap<String, usize>,
    pub frozen_commands: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reminders: Vec<ReminderReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow_up: Option<String>,
    /// The last day of each calendar limit that this case started.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub last_days: Vec<LastDay>,
    /// Fields of the synthetic replies of each step that `keep: declared` does
    /// not hand on. A star stands for each entry of a list.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub left_out: BTreeMap<String, BTreeSet<String>>,
}

/// Where a limit in calendar dates ends in one case.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LastDay {
    /// The wait with this limit. The limit of the whole case names none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    pub last_day: chrono::NaiveDate,
    /// The first instant after the last day.
    pub ends_at: String,
    pub timezone: String,
}

/// One decoded fixture file with its source document for positioned diagnostics.
pub(crate) struct LoadedFixture {
    pub scenario: Scenario,
    pub document: Document,
}

/// Load every fixture from a directory (`fixtures/`) or a single fixture file.
pub fn load(path: &Path) -> Result<ScenarioDocument> {
    let loaded = load_fixtures(path)?;
    Ok(ScenarioDocument {
        cases: loaded.into_iter().map(|fixture| fixture.scenario).collect(),
    })
}

/// Load one regular fixture file with the document its findings are placed in.
pub(crate) fn load_file(path: &Path) -> Result<LoadedFixture> {
    let unreadable = || {
        error(
            "scenario.read",
            "",
            "the fixture file could not be read",
            "Make the fixture file a readable regular file, then rerun test.",
        )
        .at(path, "")
    };
    let metadata = std::fs::symlink_metadata(path).map_err(|failure| {
        if failure.kind() == std::io::ErrorKind::NotFound {
            CoordinatorError::new("scenario.missing", "the fixture file is missing")
                .at(path, "/")
                .suggest("Add CoordinatorFixture YAML files under fixtures/ beside workflow.yaml (coordinatorctl init writes a starter), or name another fixture path with --fixtures.")
        } else {
            unreadable()
        }
    })?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(error(
            "scenario.bound",
            "",
            "the fixture path is not a regular file",
            "Replace the link or special file with a regular fixture file.",
        )
        .at(path, ""));
    }
    let mut source = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| unreadable())?
        .take(MAX_SCENARIO_BYTES + 1)
        .read_to_end(&mut source)
        .map_err(|_| unreadable())?;
    let (scenario, document) = decode_fixture_bytes(&source, &path.display().to_string())?;
    Ok(LoadedFixture { scenario, document })
}

/// Load every fixture under a directory (`fixtures/`) or a single fixture file,
/// enforcing cross-file unique IDs and separator-lookalike checks.
pub(crate) fn load_fixtures(path: &Path) -> Result<Vec<LoadedFixture>> {
    load_fixtures_with_mode(path, true)
}

/// Load every fixture under a project's `fixtures/` directory, refusing
/// non-directories, symbolic links, nested child directories, and empty directories.
pub(crate) fn load_fixtures_directory(path: &Path) -> Result<Vec<LoadedFixture>> {
    load_fixtures_with_mode(path, false)
}

fn load_fixtures_with_mode(path: &Path, allow_single_file: bool) -> Result<Vec<LoadedFixture>> {
    let unreadable = || {
        error(
            "scenario.read",
            "",
            "the fixtures path could not be read",
            "Make fixtures/ a readable directory of regular YAML files, then rerun test.",
        )
        .at(path, "")
    };
    let metadata = std::fs::symlink_metadata(path).map_err(|failure| {
        if failure.kind() == std::io::ErrorKind::NotFound {
            CoordinatorError::new("scenario.missing", "the fixtures directory is missing")
                .at(path, "/")
                .suggest("Add CoordinatorFixture YAML files under fixtures/ beside workflow.yaml (coordinatorctl init writes a starter), or name another fixture path with --fixtures.")
        } else {
            unreadable()
        }
    })?;
    if metadata.file_type().is_symlink() {
        return Err(error(
            "scenario.bound",
            "",
            "the fixtures path is a symbolic link",
            "Replace the link with a regular fixtures/ directory or regular fixture file.",
        )
        .at(path, ""));
    }
    if metadata.is_file() {
        if allow_single_file {
            return Ok(vec![load_file(path)?]);
        }
        return Err(error(
            "scenario.bound",
            "",
            "the project fixtures path must be a regular directory",
            "Replace fixtures with a regular directory holding CoordinatorFixture YAML files.",
        )
        .at(path, ""));
    }
    if !metadata.is_dir() {
        return Err(error(
            "scenario.bound",
            "",
            if allow_single_file {
                "the fixtures path is neither a directory nor a regular file"
            } else {
                "the project fixtures path must be a regular directory"
            },
            if allow_single_file {
                "Use a fixtures/ directory of regular YAML files or a single fixture file."
            } else {
                "Replace fixtures with a regular directory holding CoordinatorFixture YAML files."
            },
        )
        .at(path, ""));
    }
    let mut entries = std::fs::read_dir(path)
        .map_err(|_| unreadable())?
        .take(MAX_FIXTURES_DIR_ENTRIES + 1)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|_| unreadable())?;
    if entries.len() > MAX_FIXTURES_DIR_ENTRIES {
        let mut diagnostic = Diagnostic::error(
            "coordinator.project.too-many-files",
            "",
            format!("the fixtures directory exceeds {MAX_FIXTURES_DIR_ENTRIES} entries"),
            "Keep at most 64 fixture files under fixtures/.",
        );
        diagnostic.source = Some(Source {
            file: path.display().to_string(),
            line: None,
            column: None,
        });
        return Err(CoordinatorError::from_diagnostics(&[diagnostic]));
    }
    entries.sort_by_key(std::fs::DirEntry::file_name);
    let mut yaml_entries = Vec::new();
    let mut diagnostics = Vec::new();
    for entry in entries {
        let entry_path = entry.path();
        let kind = entry.file_type().map_err(|_| unreadable())?;
        if kind.is_dir() {
            let mut diagnostic = Diagnostic::error(
                "coordinator.project.unread-directory",
                "",
                "fixtures/ contains a child directory; fixture files must sit directly under fixtures/",
                "Move CoordinatorFixture YAML files directly into fixtures/ and remove nested directories.",
            );
            diagnostic.source = Some(Source {
                file: entry_path.display().to_string(),
                line: None,
                column: None,
            });
            diagnostics.push(diagnostic);
            continue;
        }
        if matches!(
            entry_path.extension().and_then(|value| value.to_str()),
            Some("yaml" | "yml")
        ) {
            yaml_entries.push(entry_path);
        }
    }
    if yaml_entries.is_empty() {
        if !diagnostics.is_empty() {
            let mut missing = Diagnostic::error(
                "coordinator.scenario.missing",
                "/",
                "the fixtures directory has no fixture files",
                "Add at least one CoordinatorFixture YAML file under fixtures/ (coordinatorctl init writes a starter), or name another fixture path with --fixtures.",
            );
            missing.source = Some(Source {
                file: path.display().to_string(),
                line: None,
                column: None,
            });
            diagnostics.push(missing);
            return Err(CoordinatorError::from_diagnostics(&diagnostics));
        }
        return Err(
            CoordinatorError::new("scenario.missing", "the fixtures directory has no fixture files")
                .at(path, "/")
                .suggest("Add at least one CoordinatorFixture YAML file under fixtures/ (coordinatorctl init writes a starter), or name another fixture path with --fixtures."),
        );
    }
    if yaml_entries.len() > MAX_FIXTURES_PER_PROJECT {
        let mut diagnostic = Diagnostic::error(
            "coordinator.scenarios.invalid-length",
            "",
            format!("expected from 1 to {MAX_FIXTURES_PER_PROJECT} fixture files"),
            "Keep at most 64 fixture files under fixtures/.",
        );
        diagnostic.source = Some(Source {
            file: path.display().to_string(),
            line: None,
            column: None,
        });
        diagnostics.push(diagnostic);
        return Err(CoordinatorError::from_diagnostics(&diagnostics));
    }
    let mut loaded = Vec::new();
    for file in yaml_entries {
        match load_file(&file) {
            Ok(fixture) => loaded.push(fixture),
            Err(failure) => diagnostics.extend(failure.report().into_diagnostics()),
        }
    }
    diagnostics.extend(fixture_id_diagnostics(&loaded));
    if !diagnostics.is_empty() {
        return Err(CoordinatorError::from_diagnostics(&diagnostics));
    }
    Ok(loaded)
}

/// Check that every loaded fixture declares a distinct `id` and no two IDs
/// collide after `-` / `_` normalization (CFG-ID-8).
pub(crate) fn fixture_id_diagnostics(fixtures: &[LoadedFixture]) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, fixture) in fixtures.iter().enumerate() {
        let id = fixture.scenario.name.as_str();
        if let Some(&first_index) = seen.get(id) {
            let mut diagnostic = fixture.document.diagnostic_at_value(
                Severity::Error,
                "config.duplicate-id",
                "/id",
                &format!("duplicate fixture id `{id}`"),
                "Give each fixture under fixtures/ a distinct id.",
            );
            fixtures[first_index].document.add_related_value(
                &mut diagnostic,
                "/id",
                format!("first defined as `{id}` here"),
            );
            diagnostics.push(diagnostic);
        } else {
            seen.insert(id, index);
        }
    }
    for (first_index, second_index) in lookalike_local_id_pairs(
        fixtures
            .iter()
            .map(|fixture| fixture.scenario.name.as_str()),
    ) {
        let first = &fixtures[first_index];
        let second = &fixtures[second_index];
        let message = format!(
            "local identifiers `{}` and `{}` differ only by `-` versus `_`",
            first.scenario.name, second.scenario.name
        );
        let mut diagnostic = second.document.diagnostic_at_value(
            Severity::Error,
            "coordinator.scenarios.case-id-collision",
            "/id",
            &message,
            "Rename one identifier so the two definitions remain distinct after separator normalization.",
        );
        first.document.add_related_value(
            &mut diagnostic,
            "/id",
            format!("the other definition is `{}`", first.scenario.name),
        );
        diagnostics.push(diagnostic);
    }
    diagnostics
}

/// Decode one authored fixture through the shared reader, keeping positioned findings.
pub fn decode(source: &str, file: &str) -> Result<ScenarioDocument> {
    decode_bytes(source.as_bytes(), file)
}

pub(crate) fn decode_bytes(source: &[u8], file: &str) -> Result<ScenarioDocument> {
    decode_fixture_bytes(source, file).map(|(scenario, _)| ScenarioDocument {
        cases: vec![scenario],
    })
}

pub(crate) fn decode_fixture_bytes(source: &[u8], file: &str) -> Result<(Scenario, Document)> {
    let mut hook = AuthoredExpressions;
    let decoded = Reader::new(file)
        .with_hook(&mut hook)
        .decode::<CoordinatorFixture>(source, &Expect::one(&FORMAT))
        .map_err(CoordinatorError::from_report)?;
    let scenario = decoded.value.into_scenario(&decoded.document)?;
    Ok((scenario, decoded.document))
}

fn candidate_fixture(
    file: &str,
    fixture_yaml: &[u8],
    diagnostics: &mut Report,
) -> Result<LoadedFixture> {
    let (scenario, document) = decode_fixture_bytes(fixture_yaml, file)?;
    diagnostics.extend(document.warnings());
    let invalid = |code: &str, pointer: &str, message: &str, action: &str| {
        CoordinatorError::from_diagnostics(&[document.diagnostic_at_value(
            Severity::Error,
            code,
            pointer,
            message,
            action,
        )])
    };
    if scenario.source.is_none() || scenario.expect.input.is_none() {
        return Err(invalid(
            "coordinator.scenario.source-event",
            if scenario.source.is_none() {
                "/source"
            } else {
                "/expect/input"
            },
            "The example needs a synthetic event and its expected workflow input.",
            "Set source.trigger, source.event and expect.input in the fixture.",
        ));
    }
    if scenario
        .source
        .as_ref()
        .is_some_and(|source| source.trigger.as_str() != "start")
    {
        return Err(invalid(
            "coordinator.scenario.source-event",
            "/source/trigger",
            "The event does not name the selected start.",
            "Set source.trigger to start for this procedure.",
        ));
    }
    if scenario.expect.reads.is_none() {
        return Err(invalid(
            "coordinator.scenario.expectation",
            "/expect/reads",
            "The example needs the expected reads.",
            "List the step, connection and complete input of each read in visit order.",
        ));
    }
    Ok(LoadedFixture { scenario, document })
}

fn check_candidate(
    workflow_yaml: &[u8],
    candidate: CandidateInputs<'_>,
    fixtures: &[LoadedFixture],
    diagnostics: &mut Report,
) -> Result<Vec<Value>> {
    let (definition, workflow) = Definition::for_candidate(workflow_yaml, candidate)?;
    diagnostics.extend(workflow.warnings());
    let (cases, findings) = run_fixtures(&definition, &workflow, fixtures);
    if !findings.is_empty() {
        return Err(CoordinatorError::from_diagnostics(&findings));
    }
    Ok(cases)
}

/// Check one event against the non-executable draft without admitting a run.
pub(crate) fn rehearse(
    workflow_yaml: &[u8],
    bpmn: &str,
    transforms: Option<&str>,
    contracts: &BTreeMap<String, Vec<u8>>,
    fixture_yaml: &[u8],
    diagnostics: &mut Report,
) -> Result<Value> {
    let fixture = candidate_fixture(SCENARIOS_FILE, fixture_yaml, diagnostics)?;
    let no_office = fixture.scenario.expect.follow_up.is_none();
    let mut cases = check_candidate(
        workflow_yaml,
        CandidateInputs {
            bpmn: CandidateBpmn::Draft(bpmn),
            transforms,
            contracts,
        },
        &[fixture],
        diagnostics,
    )?;
    let case = cases.pop().expect("one report per fixture");
    if no_office && case.get("followUp").is_some() {
        return Err(error(
            "scenario.expectation",
            "/expect/followUp",
            "The ending assigns follow-up work to an office.",
            "Check the ending and set expect.followUp to the intended office.",
        ));
    }
    Ok(case)
}

/// Where one case of a draft ends, whatever it expects.
pub(crate) struct Ended {
    pub state: String,
    pub outcome: Option<String>,
    /// A result whose recorded time leads to another route than the case expects.
    pub cause: Option<CoordinatorError>,
}

/// Play one case of a draft to its end. A case that cannot be played is refused.
pub(crate) fn ending(
    workflow_yaml: &[u8],
    candidate: CandidateInputs<'_>,
    fixture_yaml: &[u8],
) -> Result<Ended> {
    let fixture = candidate_fixture(SCENARIOS_FILE, fixture_yaml, &mut Report::default())?;
    let (definition, _) = Definition::for_candidate(workflow_yaml, candidate)?;
    let mut cause = None;
    let (report, _) = match play(&definition, &fixture.scenario, &mut cause) {
        Ok(ended) => ended,
        Err(refused) => return Err(cause.unwrap_or(refused)),
    };
    Ok(Ended {
        state: report.state,
        outcome: report.outcome,
        cause,
    })
}

/// Check the exact executable source and all proposed fixtures as one project.
/// No project directory or runtime configuration is consulted.
pub(crate) fn check_promotion(
    workflow_yaml: &[u8],
    executable_bpmn: &str,
    functions: &str,
    contracts: &BTreeMap<String, Vec<u8>>,
    fixtures: &BTreeMap<String, String>,
    diagnostics: &mut Report,
) -> Result<Vec<Value>> {
    let loaded = promoted_fixtures(fixtures, diagnostics)?;
    let candidate = executable(executable_bpmn, functions, contracts);
    check_candidate(workflow_yaml, candidate, &loaded, diagnostics)
}

/// What the examples of a saved version show.
#[derive(Default)]
pub(crate) struct SavedExamples {
    /// Every ending that an example reaches, or expects if it cannot run.
    pub endings: BTreeSet<String>,
    /// The examples that cannot run, because they ask one question twice.
    pub unplayed: Vec<String>,
    /// The steps that ask again in these examples.
    pub again: BTreeSet<String>,
}

impl SavedExamples {
    fn leave_out(&mut self, scenario: &Scenario) {
        self.unplayed.push(scenario.name.clone());
        self.endings.extend(scenario.expect.outcome.clone());
    }
}

/// Check a saved version like [`check_promotion`], so that its owner can open
/// it. An earlier release saved examples that ask one question twice under one
/// policy, and versions in which every route does. Only these examples are left
/// out. Every other finding refuses.
pub(crate) fn check_saved(
    workflow_yaml: &[u8],
    executable_bpmn: &str,
    functions: &str,
    contracts: &BTreeMap<String, Vec<u8>>,
    fixtures: &BTreeMap<String, String>,
    diagnostics: &mut Report,
) -> Result<SavedExamples> {
    let mut loaded = promoted_fixtures(fixtures, diagnostics)?;
    let candidate = executable(executable_bpmn, functions, contracts);
    let mut saved = SavedExamples::default();
    let (definition, workflow) = match Definition::for_candidate(workflow_yaml, candidate) {
        Err(error) if always_asks_twice(&error) => {
            for fixture in &loaded {
                saved.leave_out(&fixture.scenario);
            }
            return Ok(saved);
        }
        read => read?,
    };
    diagnostics.extend(workflow.warnings());
    let (mut cases, mut findings) = run_fixtures(&definition, &workflow, &loaded);
    if !findings.is_empty() {
        loaded.retain(|fixture| {
            let Some(step) = asks_again(&definition, fixture) else {
                return true;
            };
            saved.leave_out(&fixture.scenario);
            saved.again.insert(step);
            false
        });
        (cases, findings) = run_fixtures(&definition, &workflow, &loaded);
    }
    if !findings.is_empty() {
        return Err(CoordinatorError::from_diagnostics(&findings));
    }
    let reached = cases.iter().filter_map(|case| case["outcome"].as_str());
    saved.endings.extend(reached.map(str::to_owned));
    Ok(saved)
}

/// Whether a workflow is refused only because every route asks a question twice.
fn always_asks_twice(error: &CoordinatorError) -> bool {
    let mut findings = error.diagnostics.iter();
    !error.diagnostics.is_empty()
        && findings.all(|finding| finding.code == "coordinator.definition.repeated-question")
}

/// The step that asks again, if this is the only reason to refuse the example.
fn asks_again(definition: &Definition, fixture: &LoadedFixture) -> Option<String> {
    if !unknown_references(definition, &fixture.document, &fixture.scenario).is_empty() {
        return None;
    }
    let refused = compare(definition, &fixture.scenario).err()?;
    match *refused.refusal_detail? {
        RefusalDetail::AskedAgain { step, .. } => Some(step),
        _ => None,
    }
}

fn executable<'a>(
    bpmn: &'a str,
    functions: &'a str,
    contracts: &'a BTreeMap<String, Vec<u8>>,
) -> CandidateInputs<'a> {
    CandidateInputs {
        bpmn: CandidateBpmn::Executable(bpmn),
        transforms: Some(functions),
        contracts,
    }
}

fn promoted_fixtures(
    fixtures: &BTreeMap<String, String>,
    diagnostics: &mut Report,
) -> Result<Vec<LoadedFixture>> {
    if !(1..=MAX_FIXTURES_PER_PROJECT).contains(&fixtures.len()) {
        return Err(CoordinatorError::new(
            "scenario.bound",
            "The procedure needs one to 64 examples.",
        )
        .at(FIXTURES_DIR, "")
        .suggest("Keep one to 64 examples covering all endings."));
    }
    let mut loaded = Vec::with_capacity(fixtures.len());
    for (file, source) in fixtures {
        let fixture = candidate_fixture(file, source.as_bytes(), diagnostics)?;
        let expected = &fixture.scenario.expect;
        // A run that reaches its deadline has no ending. The example must still
        // say so, because an omitted outcome is never compared.
        let ending = expected.outcome.is_some()
            || (expected.state == "deadline-exceeded" && !expected.skip_outcome_check);
        if !ending
            || expected.elapsed_seconds.is_none()
            || (expected.follow_up.is_none() && !expected.follow_up_absent)
        {
            return Err(CoordinatorError::from_diagnostics(&[fixture
                .document
                .diagnostic_at_value(
                    Severity::Error,
                    "coordinator.scenario.expectation",
                    "/expect",
                    "The example must predict the ending, elapsed time and follow-up.",
                    "Set outcome, workflowElapsedSeconds and either followUp or followUpAbsent.",
                )]));
        }
        loaded.push(fixture);
    }
    let findings = fixture_id_diagnostics(&loaded);
    if !findings.is_empty() {
        return Err(CoordinatorError::from_diagnostics(&findings));
    }
    Ok(loaded)
}

impl CoordinatorFixture {
    fn into_scenario(self, document: &Document) -> Result<Scenario> {
        let mut findings = Vec::new();
        let mut repeated = Vec::new();
        let mut bound = |pointer: &str, valid: bool, message: &str| {
            if !valid {
                findings.push(document.diagnostic_at_value(
                    Severity::Error,
                    "coordinator.scenarios.invalid-length",
                    pointer,
                    message,
                    "Keep the authored collection or quantity within the stated bounds.",
                ));
            }
        };
        bound(
            "/replies",
            self.replies.len() <= 64,
            "expected at most 64 reply steps",
        );
        bound(
            "/recovery",
            self.recovery.len() <= 64,
            "expected at most 64 recovery steps",
        );
        bound(
            "/waits",
            self.waits.len() <= 64,
            "expected at most 64 wait steps",
        );
        bound(
            "/expect/path",
            (1..=64).contains(&self.expect.path.len()),
            "expected from 1 to 64 visited steps",
        );
        if let Some(reads) = &self.expect.reads {
            bound(
                "/expect/reads",
                reads.len() <= 64,
                "expected at most 64 reads",
            );
        }
        if let Some(messages) = &self.expect.messages {
            bound(
                "/expect/messages",
                messages.len() <= 64,
                "expected at most 64 messages",
            );
        }
        if let Some(reminders) = &self.expect.reminders {
            bound(
                "/expect/reminders",
                reminders.len() <= 64,
                "expected at most 64 reminder submissions",
            );
        }
        if let Some(samples) = &self.comparison_reads {
            let mut seen = BTreeSet::new();
            bound(
                "/comparisonReads",
                (1..=64).contains(&samples.len()),
                "expected from 1 to 64 comparison samples",
            );
            for (index, sample) in samples.iter().enumerate() {
                bound(
                    &format!("/comparisonReads/{index}"),
                    sample.valid(),
                    "expected named text fields of at most 256 bytes",
                );
                if !seen.insert(&sample.id) || self.expect.path.contains(&sample.id) {
                    repeated.push(index);
                }
            }
        }
        for (step, replies) in &self.replies {
            bound(
                &format!("/replies/{step}"),
                (1..=MAX_REPLIES_PER_STEP).contains(&replies.len()),
                &format!("expected from 1 to {MAX_REPLIES_PER_STEP} synthetic replies"),
            );
        }
        for index in repeated {
            findings.push(document.diagnostic_at_value(
                Severity::Error,
                "config.duplicate-item",
                &format!("/comparisonReads/{index}/id"),
                "A comparison sample repeats an activity or names one on the expected path.",
                "Keep one sample for each activity that the expected path does not reach.",
            ));
        }
        // A path may only revisit a step after receiving a human result, at a
        // wait or in the reply to a withdrawal that came too late.
        let answered = |step: &LocalId| {
            let mut replies = self.replies.get(step).into_iter().flatten();
            replies.any(|reply| {
                matches!(reply, AuthoredReply::Success { value, .. }
                    if crate::worker::answer_before_withdrawal(value.as_value()).is_some())
            })
        };
        // Rechecks while awaiting a new revision stay at the same step.
        let mut visited = BTreeSet::new();
        for (index, step) in self.expect.path.iter().enumerate() {
            if !visited.insert(step) {
                findings.push(document.diagnostic_at_value(
                    Severity::Error,
                    "config.duplicate-item",
                    &format!("/expect/path/{index}"),
                    "The expected path repeats a step without a review result.",
                    "List each visit once. Only a review result can start a correction.",
                ));
            }
            if matches!(
                self.waits.get(step),
                Some(AuthoredWait::Event { .. } | AuthoredWait::Events { .. })
            ) || answered(step)
            {
                visited.clear();
            }
        }
        if self.input.is_some() == self.source.is_some() {
            findings.push(document.diagnostic_at_value(
                Severity::Error,
                "coordinator.scenarios.start",
                if self.source.is_some() { "/source" } else { "" },
                "A fixture needs exactly one start.",
                "Supply input directly or use source with a trigger and a synthetic event.",
            ));
        }
        if self
            .expect
            .follow_up_absent
            .is_some_and(|none| !none || self.expect.follow_up.is_some())
        {
            findings.push(document.diagnostic_at_value(
                Severity::Error,
                "coordinator.scenario.expectation",
                "/expect/followUpAbsent",
                "Only true is valid for followUpAbsent, and it cannot accompany followUp.",
                "Name an office in followUp or set followUpAbsent to true. Omit both to leave follow-up unchecked.",
            ));
        }
        for (step, wait) in &self.waits {
            let AuthoredWait::Observations {
                final_read_at,
                responses,
                visits,
            } = wait
            else {
                continue;
            };
            if responses.is_some() == visits.is_some()
                || (visits.is_some() && final_read_at.is_some())
            {
                findings.push(document.diagnostic_at_value(
                    Severity::Error,
                    "coordinator.scenario.wait",
                    &format!("/waits/{step}"),
                    "Observations need either responses or visits. Only responses can set finalReadAt.",
                    "Use responses for a report read on one visit. Use visits, with one list for each visit, when a correction reads the report again.",
                ));
            }
        }
        let admitted_at = match DateTime::parse_from_rfc3339(&self.admitted_at) {
            Ok(timestamp) => Some(timestamp.with_timezone(&Utc)),
            Err(_) => {
                findings.push(document.diagnostic_at_value(
                    Severity::Error,
                    "coordinator.scenarios.invalid-timestamp",
                    "/admittedAt",
                    "expected an RFC 3339 timestamp",
                    "Write the admission instant with an explicit offset.",
                ));
                None
            }
        };
        if !findings.is_empty() {
            return Err(CoordinatorError::from_report(
                document.report_with(findings),
            ));
        }
        let admitted_at = admitted_at.expect("validated timestamp");
        Ok(Scenario {
            name: self.id.into_string(),
            admitted_at,
            input: self.input.map_or(Value::Null, ForeignValue::into_value),
            source: self.source,
            replies: self
                .replies
                .into_iter()
                .map(|(step, replies)| {
                    (
                        step.into_string(),
                        replies
                            .into_iter()
                            .map(|reply| match reply {
                                AuthoredReply::Success {
                                    value,
                                    at: Some(at),
                                } => Reply::Observed {
                                    at,
                                    success: value.into_value(),
                                },
                                AuthoredReply::Success { value, at: None } => Reply::Success {
                                    success: value.into_value(),
                                },
                                AuthoredReply::Retryable { code } => Reply::Retryable {
                                    retryable: code.into_string(),
                                },
                                AuthoredReply::Refused { code } => Reply::Refused {
                                    refused: code.into_string(),
                                },
                                AuthoredReply::DeclaredRefusal { refusal_code } => {
                                    Reply::DeclaredRefusal {
                                        declared_refusal: refusal_code.0,
                                    }
                                }
                                AuthoredReply::Uncertain { code } => Reply::Uncertain {
                                    uncertain: code.into_string(),
                                },
                                AuthoredReply::ReceiptExpired {} => Reply::ReceiptExpired {
                                    receipt_expired: true,
                                },
                                AuthoredReply::Response { value } => Reply::Response {
                                    response: value.into_value(),
                                },
                            })
                            .collect(),
                    )
                })
                .collect(),
            recovery: self
                .recovery
                .into_iter()
                .map(|(step, recovery)| (step.into_string(), recovery))
                .collect(),
            waits: self
                .waits
                .into_iter()
                .map(|(step, wait)| {
                    (
                        step.into_string(),
                        match wait {
                            AuthoredWait::Events { values } => Wait::Events {
                                values: values.into_iter().map(ForeignValue::into_value).collect(),
                            },
                            AuthoredWait::Event {
                                at: None,
                                final_read_at: None,
                                value,
                            } => Wait::Event {
                                value: value.into_value(),
                            },
                            AuthoredWait::Event {
                                at,
                                final_read_at,
                                value,
                            } => Wait::Timed {
                                at,
                                final_read_at,
                                value: value.into_value(),
                            },
                            AuthoredWait::Observations {
                                final_read_at,
                                responses,
                                visits,
                            } => {
                                let values = |items: Vec<ForeignValue>| {
                                    items.into_iter().map(ForeignValue::into_value).collect()
                                };
                                // The findings above admit exactly one list.
                                match (final_read_at, visits, responses) {
                                    (None, Some(visits), _) => Wait::RepeatedObservations {
                                        visits: visits.into_iter().map(values).collect(),
                                    },
                                    (Some(final_read_at), _, responses) => {
                                        Wait::TimedObservations {
                                            final_read_at,
                                            responses: values(responses.unwrap_or_default()),
                                        }
                                    }
                                    (None, None, responses) => Wait::Observations {
                                        responses: values(responses.unwrap_or_default()),
                                    },
                                }
                            }
                            AuthoredWait::Timeout {} => Wait::Timeout,
                            AuthoredWait::Cancel { responses: None } => Wait::Cancel,
                            AuthoredWait::Cancel {
                                responses: Some(responses),
                            } => Wait::CancelAfterPending {
                                responses: responses
                                    .into_iter()
                                    .map(ForeignValue::into_value)
                                    .collect(),
                            },
                        },
                    )
                })
                .collect(),
            expect: Expectation {
                input: self.expect.input.map(ForeignValue::into_value),
                reads: self.expect.reads,
                messages: self.expect.messages,
                path: self
                    .expect
                    .path
                    .into_iter()
                    .map(LocalId::into_string)
                    .collect(),
                state: self.expect.state.name().into(),
                skip_outcome_check: self.expect.outcome.is_none(),
                outcome: match self.expect.outcome {
                    Some(ExpectedOutcome::Named { value }) => Some(value.into_string()),
                    Some(ExpectedOutcome::None {}) | None => None,
                },
                output: self.expect.output.map(ForeignValue::into_value),
                elapsed_seconds: self
                    .expect
                    .workflow_elapsed_seconds
                    .map(|seconds| i64::from(seconds.get())),
                reminders: self.expect.reminders,
                follow_up: self.expect.follow_up.map(LocalId::into_string),
                follow_up_absent: self.expect.follow_up_absent.unwrap_or(false),
            },
        })
    }
}

#[cfg(feature = "schema")]
fn visit_path_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    use schemars::JsonSchema;
    // A path records visits, not a set of IDs. Uniqueness applies only
    // between review results and is checked against the fixture's waits.
    schemars::json_schema!({
        "type": "array", "minItems": 1, "maxItems": 64,
        "items": LocalId::json_schema(generator),
    })
}

#[cfg(feature = "schema")]
fn sample_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object", "minProperties": 1, "maxProperties": 64,
        "propertyNames": generator.subschema_for::<ExternalId>(),
        "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 },
    })
}

#[cfg(feature = "schema")]
fn comparison_events_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object", "minProperties": 1, "maxProperties": 255,
        "propertyNames": generator.subschema_for::<ExternalId>(),
        "additionalProperties": {
            "type": "object", "minProperties": 1, "maxProperties": 64,
            "propertyNames": generator.subschema_for::<ExternalId>(),
            "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 },
        },
    })
}

#[cfg(feature = "schema")]
fn replies_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<LocalId>(),
        "maxProperties": 64,
        "additionalProperties": {
            "type": "array", "minItems": 1, "maxItems": MAX_REPLIES_PER_STEP,
            "items": generator.subschema_for::<AuthoredReply>(),
        },
    })
}

#[cfg(feature = "schema")]
fn recovery_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<LocalId>(),
        "maxProperties": 64,
        "additionalProperties": generator.subschema_for::<Recovery>(),
    })
}

#[cfg(feature = "schema")]
fn waits_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<LocalId>(),
        "maxProperties": 64,
        "additionalProperties": generator.subschema_for::<AuthoredWait>(),
    })
}

#[cfg(feature = "schema")]
pub fn fixture_schema() -> std::result::Result<String, serde_json::Error> {
    let mut schema = serde_json::to_value(schemars::schema_for!(CoordinatorFixture))?;
    let expectation = &mut schema["$defs"]["AuthoredExpectation"];
    expectation["properties"]["followUpAbsent"]["const"] = json!(true);
    expectation["not"] = json!({"required":["followUp","followUpAbsent"]});
    let wait = &mut schema["$defs"]["AuthoredWait"];
    wait["if"] = json!({"required":["finalReadAt","responses"]});
    wait["then"] = json!({"properties":{"responses":{"minItems":2}}});
    schema["oneOf"] = json!([
        {"description":"Start with a workflow input.", "required":["input"]},
        {"description":"Start from a synthetic product event.", "required":["source"]}
    ]);
    crate::schema::finish(&mut schema, API_VERSION, KIND, SCHEMA_ID);
    Ok(format!("{}\n", serde_json::to_string_pretty(&schema)?))
}

/// This runner never resolves runtime configuration or opens network/database I/O.
/// Responses, outages and recovery are synthetic scenario replies, not Dispatch
/// or downstream product proofs. Time advances to authored wait instants and
/// stated timeouts, bounded by the workflow deadline.
pub fn run(definition: &Definition, scenario: &Scenario) -> Result<ScenarioReport> {
    let (report, differences) = compare(definition, scenario)?;
    match differences.into_iter().next() {
        Some(mismatch) => Err(mismatch),
        None => Ok(report),
    }
}

/// One finished run and each way it differs from its expectation. A result
/// recorded on the other side of its limit comes first, because the later
/// differences follow from it.
fn compare(
    definition: &Definition,
    scenario: &Scenario,
) -> Result<(ScenarioReport, Vec<CoordinatorError>)> {
    let mut cause = None;
    match simulate(definition, scenario, &mut cause) {
        Ok(report) => {
            let differences = mismatches(scenario, &report);
            Ok((report, cause.into_iter().chain(differences).collect()))
        }
        Err(refused) => Err(cause.unwrap_or(refused)),
    }
}

#[cfg(test)]
mod procedure_tests {
    use super::*;
    fn example(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples")
            .join(name)
    }

    #[test]
    fn a_bounded_read_cannot_fail_to_open_and_also_supply_observations() {
        let project = example("external-job");
        let definition = Definition::load(&project).unwrap();
        let mut case = load(&project.join("fixtures/read-current-authority-refused.yaml"))
            .unwrap()
            .cases
            .remove(0);
        assert_eq!(run(&definition, &case).unwrap().state, "refused");
        case.waits.insert(
            "await-terminal".into(),
            Wait::Observations {
                responses: vec![json!({"status":200,"body":{"jobId":"job-001","state":"running"}})],
            },
        );
        let error = run(&definition, &case).err().expect("unused observation");
        assert_eq!(error.code, "scenario.wait-observation");
        assert_eq!(
            error.field.as_deref(),
            Some("/waits/await-terminal/responses/0")
        );
    }

    #[test]
    fn a_poll_recovers_only_after_a_retryable_or_uncertain_opening_attempt() {
        let project = example("external-job");
        let definition = Definition::load(&project).unwrap();
        let mut case = load(&project.join("fixtures/complete-after-pending.yaml"))
            .unwrap()
            .cases
            .remove(0);
        case.recovery.insert("read".into(), Recovery::RetrySame);
        case.replies.insert(
            "read".into(),
            vec![
                Reply::Retryable {
                    retryable: "credential-unavailable".into(),
                },
                Reply::Uncertain {
                    uncertain: "transport-uncertain".into(),
                },
            ],
        );
        let report = run(&definition, &case).unwrap();
        assert_eq!(report.call_attempts["read"], 3);
        assert_eq!(report.elapsed_seconds, 30);

        case.replies.get_mut("read").unwrap().push(Reply::Refused {
            refused: "credential-refused".into(),
        });
        let error = run(&definition, &case).err().expect("unused observation");
        assert_eq!(
            error.field.as_deref(),
            Some("/waits/await-terminal/responses/0")
        );
    }

    #[test]
    fn a_terminal_opening_read_settles_once_and_rejects_later_samples() {
        let project = example("external-job");
        let definition = Definition::load(&project).unwrap();
        let mut case = load(&project.join("fixtures/complete-after-pending.yaml"))
            .unwrap()
            .cases
            .remove(0);
        case.replies.clear();
        let settled = json!({"status":200,"body":{"jobId":"job-001","state":"succeeded"}});
        case.waits.insert(
            "await-terminal".into(),
            Wait::Observations {
                responses: vec![settled.clone()],
            },
        );
        case.expect.elapsed_seconds = Some(0);
        let report = run(&definition, &case).unwrap();
        assert_eq!(report.call_attempts["read"], 1);
        assert_eq!(report.path, ["read", "await-terminal", "report-terminal"]);

        let Some(Wait::Observations { responses }) = case.waits.get_mut("await-terminal") else {
            unreachable!()
        };
        responses.push(settled);
        let error = run(&definition, &case).err().expect("duplicate terminal");
        assert_eq!(error.code, "scenario.wait-observation");
        assert_eq!(
            error.field.as_deref(),
            Some("/waits/await-terminal/responses/1")
        );
    }

    #[test]
    #[cfg(feature = "schema")]
    fn fixture_schema_requires_an_opening_response_before_a_delayed_final_read() {
        let schema: Value = serde_json::from_str(&fixture_schema().unwrap()).unwrap();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let bytes =
            std::fs::read(example("school-transport").join("fixtures/conditional.yaml")).unwrap();
        let mut fixture = Reader::new("fixture.yaml")
            .scan(&bytes)
            .unwrap()
            .unwrap()
            .to_json_value();
        fixture["waits"]["await-assessment"]["finalReadAt"] = json!("2026-10-15T00:00:00Z");
        assert!(validator.is_valid(&fixture));
        fixture["source"]["comparisonEvents"] =
            json!({"district.received":{"/data/newApplication":"other"}});
        assert!(validator.is_valid(&fixture));
        fixture["waits"]["await-assessment"]["responses"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        assert!(!validator.is_valid(&fixture));
        fixture["waits"]["await-assessment"]
            .as_object_mut()
            .unwrap()
            .remove("finalReadAt");
        assert!(validator.is_valid(&fixture));
    }

    #[test]
    fn a_delayed_final_read_needs_a_separate_opening_observation() {
        let project = example("school-transport");
        let definition = Definition::load(&project).unwrap();
        let mut case = load(&project.join("fixtures/conditional.yaml"))
            .unwrap()
            .cases
            .remove(0);
        let wait = case.waits.get_mut("await-assessment").unwrap();
        let Wait::Observations { responses } = wait else {
            unreachable!()
        };
        *wait = Wait::TimedObservations {
            final_read_at: case.admitted_at + chrono::Duration::days(1),
            responses: vec![responses.pop().unwrap()],
        };
        case.expect.elapsed_seconds = Some(86_400);
        let error = run(&definition, &case).err().expect("no opening read");
        assert_eq!(error.code, "scenario.wait-observation");
        assert_eq!(
            error.field.as_deref(),
            Some("/waits/await-assessment/finalReadAt")
        );
    }

    #[test]
    fn reads_check_exact_disclosures_in_visit_order_without_retries_or_polls() {
        let project = example("school-transport");
        let definition = Definition::load(&project).unwrap();
        let bytes = std::fs::read(project.join("fixtures/conditional.yaml")).unwrap();
        let mut fixture = Reader::new(SCENARIOS_FILE)
            .scan(&bytes)
            .unwrap()
            .unwrap()
            .to_json_value();
        fixture["replies"]["read-selection"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"type":"retryable","code":"external-unavailable"}));
        fixture["recovery"] = json!({"read-selection":"retry-same"});
        let check = |reads: Value| {
            let mut case = fixture.clone();
            case["expect"]["reads"] = reads;
            let yaml = serde_norway::to_string(&case).unwrap();
            let (scenario, _) = decode_fixture_bytes(yaml.as_bytes(), SCENARIOS_FILE)?;
            run(&definition, &scenario)
        };
        let first = json!({"step":"read-selection","connection":"district",
            "input":{"path":"applications/selection","query":{"application":"application-21"}}});
        let second = json!({"step":"read-assessment","connection":"authority",
            "input":{"path":"stops/assessment","query":{"route":"R9","stop":"S2","planRevision":"7"}}});
        let report = check(json!([first, second])).unwrap();
        assert_eq!(report.call_attempts["read-selection"], 2);
        assert_eq!(report.elapsed_seconds, 21600);
        let mut wrong_connection = first.clone();
        wrong_connection["connection"] = json!("authority");
        let mut wrong_step = second.clone();
        wrong_step["step"] = json!("read-selection");
        let mut unexpected = second.clone();
        unexpected["input"]["query"]["private-field"] = json!("private-value");
        for reads in [
            json!([]),
            json!([first]),
            json!([first, second, second]),
            json!([second, first]),
            json!([wrong_connection, second]),
            json!([first, wrong_step]),
            json!([first, unexpected]),
        ] {
            let refused = check(reads).err().expect("read mismatch");
            assert_eq!(refused.code, "scenario.expectation");
            assert!(refused
                .field
                .as_deref()
                .unwrap()
                .starts_with("/expect/reads"));
            for private in [
                "private-field",
                "private-value",
                "application-21",
                "planRevision",
            ] {
                assert!(!refused.to_string().contains(private));
                assert!(!serde_json::to_string(&report).unwrap().contains(private));
            }
        }
        let too_many = check(Value::Array(vec![first; 65]))
            .err()
            .expect("read limit");
        assert_eq!(too_many.field.as_deref(), Some("/expect/reads"));
    }

    #[test]
    fn notice_expectations_cover_each_main_route_submission_once() {
        let root = example("revise-application");
        let definition = Definition::load(&root).unwrap();
        let bytes = std::fs::read(root.join("fixtures/correct-twice.yaml")).unwrap();
        let mut fixture = Reader::new(SCENARIOS_FILE)
            .scan(&bytes)
            .unwrap()
            .unwrap()
            .to_json_value();
        let expected = fixture["expect"]["messages"][0].clone();
        let mut check = |messages: Value| {
            fixture["expect"]["messages"] = messages;
            let (scenario, _) =
                decode_fixture_bytes(&serde_json::to_vec(&fixture).unwrap(), SCENARIOS_FILE)?;
            run(&definition, &scenario)
        };
        let report = check(json!([expected])).unwrap();
        assert_eq!(report.call_attempts["notify"], 1);
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("permits@example.invalid"));
        let mut stale = expected.clone();
        stale["input"]["data"]["reviewedRevision"] = json!("1");
        let mut redirected = expected.clone();
        redirected["connection"] = json!("another-service");
        for (messages, field) in [
            (json!([]), "/expect/messages"),
            (json!([stale]), "/expect/messages/0"),
            (json!([redirected]), "/expect/messages/0"),
            (json!([expected, expected]), "/expect/messages/1"),
            (Value::Array(vec![expected; 65]), "/expect/messages"),
        ] {
            let err = check(messages).err().expect("unmatched notice");
            assert_eq!(err.field.as_deref(), Some(field));
            assert!(!err.to_string().contains("permits@example.invalid"));
        }
    }

    #[test]
    fn follow_up_absence_requires_explicit_true_and_survives_native_execution() {
        let project = example("school-transport");
        let definition = Definition::load(&project).unwrap();
        let bytes = std::fs::read(project.join("fixtures/conditional.yaml")).unwrap();
        let mut fixture = Reader::new(SCENARIOS_FILE)
            .scan(&bytes)
            .unwrap()
            .unwrap()
            .to_json_value();
        #[cfg(feature = "schema")]
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&serde_json::from_str(&fixture_schema().unwrap()).unwrap())
            .unwrap();
        let read = |fixture: &Value| {
            let yaml = serde_norway::to_string(fixture).unwrap();
            let decoded = decode_fixture_bytes(yaml.as_bytes(), SCENARIOS_FILE);
            #[cfg(feature = "schema")]
            assert_eq!(validator.is_valid(fixture), decoded.is_ok());
            decoded.map(|(scenario, _)| scenario)
        };
        fixture["expect"]
            .as_object_mut()
            .unwrap()
            .remove("followUp");
        let legacy = read(&fixture).unwrap();
        assert_eq!(
            run(&definition, &legacy).unwrap().follow_up.as_deref(),
            Some("accessibility")
        );
        fixture["expect"]["followUpAbsent"] = json!(true);
        let explicit = read(&fixture).unwrap();
        let error = run(&definition, &explicit).err().expect("unexpected duty");
        assert_eq!(error.field.as_deref(), Some("/expect/followUpAbsent"));
        // A stopped case belongs to the run limit's office, so only a
        // procedure without one can predict that nobody takes over.
        let unassigned = std::fs::read_to_string(project.join("fixtures/unavailable.yaml"))
            .unwrap()
            .replace("  followUp: transport\n", "  followUpAbsent: true\n");
        let retry = decode(&unassigned, SCENARIOS_FILE).unwrap().cases.remove(0);
        let error = run(&definition, &retry).err().expect("a stopped case");
        assert_eq!(error.field.as_deref(), Some("/expect/followUpAbsent"));
        let mut snapshot: Value = serde_json::from_str(&definition.snapshot().unwrap()).unwrap();
        snapshot["workflow"]
            .as_object_mut()
            .unwrap()
            .remove("deadlineFollowUp");
        let unowned = Definition::from_snapshot(&snapshot.to_string()).unwrap();
        assert!(run(&unowned, &retry).unwrap().follow_up.is_none());
        for value in [
            json!({"followUpAbsent":false}),
            json!({"followUpAbsent":true,"followUp":"accessibility"}),
        ] {
            let mut invalid = fixture.clone();
            invalid["expect"]
                .as_object_mut()
                .unwrap()
                .extend(value.as_object().unwrap().clone());
            let error = read(&invalid).err().expect("invalid follow-up assertion");
            assert_eq!(error.field.as_deref(), Some("/expect/followUpAbsent"));
        }
    }

    fn report_candidate() -> (String, String, String) {
        let project = example("school-transport");
        let workflow = std::fs::read_to_string(project.join("workflow.yaml"))
            .unwrap()
            .replace("    submitted:", "    start:")
            .replace("      report:", "      publication:")
            .replace("name: report}", "name: publication}");
        let bpmn = std::fs::read_to_string(project.join("procedure.bpmn"))
            .unwrap()
            .replace("read-assessment.report", "read-assessment.publication")
            .replace("isExecutable=\"true\"", "isExecutable=\"false\"");
        let source = std::fs::read_to_string(project.join("functions.rhai")).unwrap();
        (workflow, bpmn, source)
    }

    #[test]
    fn promotion_requires_executable_bpmn_and_a_complete_named_example() {
        let (workflow, draft, source) = report_candidate();
        let executable = draft.replace("isExecutable=\"false\"", "isExecutable=\"true\"");
        let fixture =
            std::fs::read_to_string(example("school-transport").join("fixtures/conditional.yaml"))
                .unwrap()
                .replace("trigger: submitted", "trigger: start");
        let empty_contracts = BTreeMap::new();
        let check = |bpmn: &str, text: &str| {
            check_promotion(
                workflow.as_bytes(),
                bpmn,
                &source,
                &empty_contracts,
                &BTreeMap::from([("fixtures/conditional.yaml".into(), text.to_owned())]),
                &mut Report::default(),
            )
        };
        assert_eq!(
            check(&draft, &fixture).unwrap_err().code,
            "coordinator.procedure.invalid"
        );
        assert_eq!(check(&executable, &fixture).unwrap()[0]["status"], "passed");
        let missing = fixture.replace("  followUp: accessibility", "");
        let refusal = check(&executable, &missing).unwrap_err();
        assert_eq!(refusal.field.as_deref(), Some("/expect"));
        let unexpected = fixture.replace("followUp: accessibility", "followUpAbsent: true");
        assert_eq!(
            check(&executable, &unexpected)
                .unwrap_err()
                .field
                .as_deref(),
            Some("/expect/followUpAbsent")
        );

        // Only a predicted deadline explains why no ending is named, and the
        // example must say so itself.
        let original = Reader::new("fixture.yaml")
            .scan(fixture.as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value();
        let outcome = |state: &str, outcome: Option<Value>| {
            let mut case = original.clone();
            case["expect"]["state"] = json!(state);
            case["expect"].as_object_mut().unwrap().remove("outcome");
            if let Some(outcome) = outcome {
                case["expect"]["outcome"] = outcome;
            }
            check(&executable, &case.to_string()).unwrap_err()
        };
        let none = || Some(json!({"type":"none"}));
        for refusal in [
            outcome("completed", None),
            outcome("completed", none()),
            outcome("deadline-exceeded", None),
        ] {
            assert_eq!(refusal.field.as_deref(), Some("/expect"));
        }
        // This route continues to its ending, so the prediction is wrong.
        let refusal = outcome("deadline-exceeded", none());
        assert_ne!(refusal.field.as_deref(), Some("/expect"));
    }

    #[test]
    fn rehearsal_compiles_a_report_wait_with_its_timer_and_observation_checks() {
        let (workflow, bpmn, source) = report_candidate();
        let empty_contracts = BTreeMap::new();
        let (definition, _) = Definition::for_candidate(
            workflow.as_bytes(),
            CandidateInputs {
                bpmn: CandidateBpmn::Draft(&bpmn),
                transforms: Some(&source),
                contracts: &empty_contracts,
            },
        )
        .unwrap();
        let flow = definition.workflow;
        assert!(flow.observation_checks.contains_key("read-assessment"));
        assert!(matches!(
            &flow.steps["await-assessment"],
            Step::WaitFor { timeout_seconds: Some(86_400), on_timeout: Some(next), .. }
            if next == "outstanding"
        ));
        let fixture =
            std::fs::read_to_string(example("school-transport").join("fixtures/conditional.yaml"))
                .unwrap()
                .replace("trigger: submitted", "trigger: start");
        let run = |fixture: &str| {
            rehearse(
                workflow.as_bytes(),
                &bpmn,
                Some(&source),
                &empty_contracts,
                fixture.as_bytes(),
                &mut Report::default(),
            )
        };
        let case = run(&fixture).unwrap();
        assert_eq!(case["followUp"], "accessibility");
        let (head, _) = fixture.split_once("waits:").unwrap();
        let (_, tail) = fixture.split_once("expect:").unwrap();
        let timeout = format!("{head}waits:\n  await-assessment: {{type: timeout}}\nexpect:{tail}");
        let error = run(&timeout).unwrap_err();
        assert_eq!(error.field.as_deref(), Some("/waits/await-assessment/type"));
    }

    #[test]
    fn a_reminder_cannot_be_a_send_on_the_main_route() {
        let (workflow, bpmn, source) = report_candidate();
        let mut candidate = Reader::new("workflow.yaml")
            .scan(workflow.as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value();
        candidate["operations"]["notify"] =
            json!({"uses":"messaging.submit-message/v1","connection":"notices"});
        candidate["workflow"]["activities"]["notify"] =
            json!({"kind":"action","elements":["notify"]});
        candidate["workflow"]["bindings"]["notify"] = json!({
            "type":"call","operation":"notify","input":{"type":"literal",
                "value":{"senderProfile":"transactional","to":{"email":"central@example.invalid"},
                    "template":{"id":"check-current-reviews","version":"1"},"locale":"en","data":{}}}
        });
        let direct = bpmn
            .replace(
                r#"sourceRef="Start" targetRef="read-selection"/>"#,
                r#"sourceRef="Start" targetRef="notify"/>
            <bpmn:serviceTask id="notify" name="Notify the office">
              <bpmn:incoming>Flow_1</bpmn:incoming>
              <bpmn:outgoing>Sent</bpmn:outgoing>
            </bpmn:serviceTask>
            <bpmn:sequenceFlow id="Sent" sourceRef="notify" targetRef="read-selection"/>"#,
            )
            .replacen("<bpmn:incoming>Flow_1", "<bpmn:incoming>Sent", 1);
        let yaml = serde_norway::to_string(&candidate).unwrap();
        let empty_contracts = BTreeMap::new();
        let error = Definition::for_candidate(
            yaml.as_bytes(),
            CandidateInputs {
                bpmn: CandidateBpmn::Draft(&direct),
                transforms: Some(&source),
                contracts: &empty_contracts,
            },
        )
        .err()
        .expect("direct message refused");
        assert_eq!(error.code, "procedure.source", "{}", error.message);
        assert_eq!(error.field.as_deref(), Some("/workflow/bindings/notify"));
    }

    #[test]
    fn rehearsal_refuses_external_assets_and_waits_without_report_checks() {
        let (workflow, bpmn, source) = report_candidate();
        let empty_contracts = BTreeMap::new();
        let refusal = |yaml: &str, source: Option<&str>| {
            Definition::for_candidate(
                yaml.as_bytes(),
                CandidateInputs {
                    bpmn: CandidateBpmn::Draft(&bpmn),
                    transforms: source,
                    contracts: &empty_contracts,
                },
            )
            .err()
            .expect("candidate refused")
        };
        let candidate = Reader::new("workflow.yaml")
            .scan(workflow.as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value();
        let mut pin = candidate.clone();
        pin["workflow"]["activities"]["assessment"]["pack"] = json!({
            "publisher":"source", "id":"sample", "version":"1.0.0",
            "activity":"assessment", "digest":format!("sha256:{}", "0".repeat(64))
        });
        let mut imported = candidate.clone();
        imported["contracts"]["sample"] = json!({"type":"breg", "source":"contract.json"});
        let mut other_source = candidate.clone();
        other_source["transforms"]["observe-assessment"]["source"] = json!("other.rhai");
        let mut ungrouped = candidate;
        ungrouped["workflow"]["activities"] = json!({});
        for invalid in [pin, imported, other_source, ungrouped] {
            let yaml = serde_norway::to_string(&invalid).unwrap();
            assert_eq!(refusal(&yaml, Some(&source)).code, "procedure.source");
        }
        assert_eq!(refusal(&workflow, None).code, "procedure.source");
        let oversized = " ".repeat(crate::functions::MAXIMUM_FUNCTION_SOURCE_BYTES as usize + 1);
        assert_eq!(
            refusal(&workflow, Some(&oversized)).code,
            "transform.source-limit"
        );
        assert!(refusal(&workflow, Some("fn invalid() {}"))
            .code
            .contains("transform.definition"));
    }

    #[test]
    fn rehearsal_requires_an_event_and_its_projection_and_never_loads_assets() {
        let project = example("school-transport");
        let workflow = std::fs::read(project.join("workflow.yaml")).unwrap();
        let bytes = std::fs::read(project.join("fixtures/conditional.yaml")).unwrap();
        let mut fixture = Reader::new(SCENARIOS_FILE)
            .scan(&bytes)
            .unwrap()
            .unwrap()
            .to_json_value();
        let empty_contracts = BTreeMap::new();
        let refusal = |source: &Value| {
            let yaml = serde_norway::to_string(source).unwrap();
            rehearse(
                &workflow,
                "",
                None,
                &empty_contracts,
                yaml.as_bytes(),
                &mut Report::default(),
            )
            .unwrap_err()
        };
        assert_eq!(refusal(&fixture).field.as_deref(), Some("/source/trigger"));
        fixture["source"]["trigger"] = json!("start");
        fixture["expect"].as_object_mut().unwrap().remove("reads");
        assert_eq!(refusal(&fixture).field.as_deref(), Some("/expect/reads"));
        fixture["expect"]["reads"] = json!([]);
        let mut direct = fixture.clone();
        direct.as_object_mut().unwrap().remove("source");
        direct["input"] = fixture["expect"]["input"].clone();
        assert_eq!(refusal(&direct).field.as_deref(), Some("/source"));
        let mut unchecked = fixture.clone();
        unchecked["expect"].as_object_mut().unwrap().remove("input");
        assert_eq!(refusal(&unchecked).field.as_deref(), Some("/expect/input"));
        // A missing Transform must be refused before parsing the BPMN, even
        // when the example has a valid source file on disk.
        assert_eq!(refusal(&fixture).code, "procedure.source");
    }

    #[test]
    fn a_wrong_start_stops_before_any_synthetic_call_needs_a_reply() {
        let project = example("revise-application");
        let definition = Definition::load(&project).unwrap();
        let mut case = load(&project.join("fixtures/declined.yaml"))
            .unwrap()
            .cases
            .remove(0);
        case.replies.clear();
        case.expect.input = Some(json!({"applicationId":"other-application"}));
        let refused = run(&definition, &case).err().expect("wrong application");
        assert_eq!(refused.code, "scenario.expectation");
        assert_eq!(refused.field.as_deref(), Some("/expect/input"));
        assert!(!refused.message.contains("other-application"));
    }

    #[test]
    fn reminder_expectations_are_bounded_and_never_accept_a_message_payload() {
        let input =
            std::fs::read(example("revise-application").join("fixtures/declined.yaml")).unwrap();
        let mut doc = Reader::new("fixture.yaml")
            .scan(&input)
            .unwrap()
            .unwrap()
            .to_json_value();
        let expected =
            json!({"step":"await-review","visit":1,"elapsedSeconds":60,"status":"accepted"});
        for (field, value) in [
            ("visit", json!(0)),
            ("elapsedSeconds", json!(MAXIMUM_ELAPSED_SECONDS + 1)),
            ("status", json!("delivered")),
            ("message", json!("private-content")),
        ] {
            doc["expect"]["reminders"] = json!([expected]);
            doc["expect"]["reminders"][0][field] = value;
            let finding = decode(&doc.to_string(), "fixture.yaml")
                .err()
                .expect("invalid expectation");
            assert_eq!(
                finding.field.as_deref().unwrap(),
                format!("/expect/reminders/0/{field}")
            );
            assert!(!finding.message.contains("private-content"));
        }
    }

    #[test]
    fn review_receipt_must_bind_the_request_even_without_a_result() {
        let root = example("standalone-review");
        let definition = Definition::load(&root).unwrap();
        let mut scenario = load(&root.join("fixtures/timeout-approved.yaml"))
            .unwrap()
            .cases
            .remove(0);
        // An unpinned selection delegates the version, never the policy id.
        scenario.input["policy"] = json!({"id": "notice-review"});
        execute(&definition, &scenario).unwrap();
        for (field, replacement, member) in [
            ("/policy/id", json!("other-review"), "policy"),
            ("/subject/version", json!("other-revision"), "subject"),
            ("/requestId", json!(uuid::Uuid::nil()), "requestId"),
        ] {
            let Reply::Success { success } = &mut scenario.replies.get_mut("submit").unwrap()[0]
            else {
                unreachable!()
            };
            let original = success.clone();
            *success.pointer_mut(field).unwrap() = replacement;
            let refusal = execute(&definition, &scenario)
                .err()
                .expect("a timeout cannot legitimize a different acceptance");
            assert_eq!(refusal.code, "scenario.reply");
            assert_eq!(
                refusal.field.as_deref().unwrap(),
                format!("/replies/submit/0/value/{member}")
            );
            scenario.replies.get_mut("submit").unwrap()[0] = Reply::Success { success: original };
        }
    }

    /// A wait can also accept whatever its final read finds. Keep that
    /// runtime rule covered beside the cutoff this example selects.
    fn without_cutoff(definition: &Definition) -> Definition {
        let mut snapshot: Value = serde_json::from_str(&definition.snapshot().unwrap()).unwrap();
        snapshot["workflow"]
            .as_object_mut()
            .unwrap()
            .remove("completionCutoffs")
            .unwrap();
        Definition::from_snapshot(&snapshot.to_string()).unwrap()
    }

    #[test]
    fn event_arrival_respects_the_authoritative_read_at_timeout() {
        let root = example("standalone-review");
        let cutoff = Definition::load(&root).unwrap();
        let open = without_cutoff(&cutoff);
        let approved =
            std::fs::read_to_string(root.join("fixtures/approved-exact-result.yaml")).unwrap();
        for (day, expected) in [(10, 10), (14, 14), (15, 14)] {
            let at = format!("2026-12-{:02}T09:00:00Z", 1 + day);
            let mut doc = Reader::new("fixture.yaml")
                .scan(approved.as_bytes())
                .unwrap()
                .unwrap()
                .to_json_value();
            doc["admittedAt"] = json!("2026-12-01T09:00:00Z");
            doc["waits"]["await-result"]["at"] = json!(at);
            doc["waits"]["await-result"]["value"]["completedAt"] = json!(at);
            doc["waits"]["await-result"]["value"]["availableUntil"] = json!("2027-01-31T09:00:00Z");
            let (mut scenario, _) =
                decode_fixture_bytes(&serde_json::to_vec(&doc).unwrap(), "fixture.yaml").unwrap();
            if day > 14 {
                scenario.replies = load(&root.join("fixtures/timeout-approved.yaml"))
                    .unwrap()
                    .cases
                    .remove(0)
                    .replies;
            }
            for definition in [&open, &cutoff] {
                let report = execute(definition, &scenario).unwrap();
                assert_eq!(report.elapsed_seconds, expected * 86400);
                assert_eq!(
                    report.path.last().unwrap(),
                    if day > 14 {
                        "report-timeout-withdrawal"
                    } else {
                        "report-result"
                    }
                );
            }
        }
    }

    #[test]
    fn delayed_final_read_distinguishes_availability_from_decision_time() {
        let root = example("standalone-review");
        let cutoff = Definition::load(&root).unwrap();
        let open = without_cutoff(&cutoff);
        let input = std::fs::read(root.join("fixtures/approved-exact-result.yaml")).unwrap();
        let mut doc = Reader::new("fixture.yaml")
            .scan(&input)
            .unwrap()
            .unwrap()
            .to_json_value();
        doc["waits"]["await-result"]["at"] = json!("2026-10-29T00:00:00Z");
        doc["waits"]["await-result"]["finalReadAt"] = json!("2026-10-30T00:00:00Z");
        for (definition, day, late) in [
            (&open, 29, false),
            (&cutoff, 27, false),
            (&cutoff, 28, false),
            (&cutoff, 29, true),
        ] {
            doc["waits"]["await-result"]["value"]["completedAt"] =
                json!(format!("2026-10-{day}T00:00:00Z"));
            let (mut scenario, _) =
                decode_fixture_bytes(&serde_json::to_vec(&doc).unwrap(), "fixture.yaml").unwrap();
            if late {
                scenario.replies = load(&root.join("fixtures/timeout-approved.yaml"))
                    .unwrap()
                    .cases
                    .remove(0)
                    .replies;
            }
            let report = execute(definition, &scenario).unwrap();
            assert_eq!(report.elapsed_seconds, 16 * 86400);
            assert_eq!(
                report.path.last().unwrap(),
                if late {
                    "report-timeout-withdrawal"
                } else {
                    "report-result"
                }
            );
        }
        doc["waits"]["await-result"]["value"]["completedAt"] = json!("2026-10-27T00:00:00Z");
        doc["waits"]["await-result"]["finalReadAt"] = json!("2026-10-27T00:00:00Z");
        let (scenario, _) =
            decode_fixture_bytes(&serde_json::to_vec(&doc).unwrap(), "fixture.yaml").unwrap();
        let finding = execute(&cutoff, &scenario)
            .err()
            .expect("the final read must be due");
        assert_eq!(
            finding.field.as_deref(),
            Some("/waits/await-result/finalReadAt")
        );
        doc["waits"]["await-result"]["finalReadAt"] = json!("2026-11-14T00:00:00Z");
        let (scenario, _) =
            decode_fixture_bytes(&serde_json::to_vec(&doc).unwrap(), "fixture.yaml").unwrap();
        let report = execute(&cutoff, &scenario).unwrap();
        assert_eq!(report.state, "deadline-exceeded");
        assert_eq!(report.elapsed_seconds, 30 * 86400);
        assert_eq!(report.follow_up.as_deref(), Some("review"));
    }

    #[test]
    fn record_read_checks_the_requested_id_in_both_envelope_and_provenance() {
        let root = example("record-lookup");
        let definition = Definition::load(&root).unwrap();
        for fields in [&["data"][..], &["provenance"], &["data", "provenance"]] {
            let mut scenario =
                load(&root.join("fixtures/one-record-found-and-read-with-provenance.yaml"))
                    .unwrap()
                    .cases
                    .remove(0);
            let Reply::Success { success } = &mut scenario.replies.get_mut("read").unwrap()[0]
            else {
                unreachable!()
            };
            for field in fields {
                success[*field]["recordId"] = json!("00000000-0000-4000-8000-000000000002");
            }
            let error = run(&definition, &scenario)
                .err()
                .expect("a read cannot identify a different record");
            assert_eq!(error.code, "scenario.reply");
            assert_eq!(error.field.as_deref(), Some("/replies/read/0"));
        }
    }

    #[test]
    fn permit_read_must_answer_the_requested_application() {
        let root = example("permit-decision");
        let definition = Definition::load(&root).unwrap();
        let mut scenario = load(&root.join("fixtures/reply-on-day-ten.yaml"))
            .unwrap()
            .cases
            .remove(0);
        scenario.input["applicationId"] = json!("00000000-0000-4000-8000-000000000002");
        let error = run(&definition, &scenario)
            .err()
            .expect("a different application cannot go to review");
        assert_eq!(error.code, "scenario.reply");
        assert_eq!(error.field.as_deref(), Some("/replies/read-application/0"));
    }

    #[test]
    fn first_correction_read_must_answer_the_requested_record() {
        let root = example("revise-application");
        let definition = Definition::load(&root).unwrap();
        let mut scenario = load(&root.join("fixtures/correct-twice.yaml"))
            .unwrap()
            .cases
            .remove(0);
        scenario.input["applicationId"] = json!("00000000-0000-4000-8000-000000000002");
        let error = run(&definition, &scenario)
            .err()
            .expect("wrong record must stop at the read");
        assert_eq!(error.code, "scenario.reply");
        assert_eq!(error.field.as_deref(), Some("/replies/read-application/0"));
    }

    #[test]
    fn regressed_revision_stops_at_the_read_that_returned_it() {
        let root = example("revise-application");
        let definition = Definition::load(&root).unwrap();
        let mut scenario = load(&root.join("fixtures/correct-twice.yaml"))
            .unwrap()
            .cases
            .remove(0);
        let replies = scenario.replies.get_mut("read-application").unwrap();
        let Reply::Success { success } = &replies[0] else {
            unreachable!()
        };
        replies[2] = Reply::Success {
            success: success.clone(),
        };
        let error = run(&definition, &scenario)
            .err()
            .expect("cannot consume an older revision");
        assert_eq!(error.code, "scenario.reply");
        assert_eq!(error.field.as_deref(), Some("/replies/read-application/2"));
    }

    #[test]
    fn correction_rejects_a_reused_request_or_result_from_two_reviews_ago() {
        let root = example("revise-application");
        let definition = Definition::load(&root).unwrap();
        for (field, code) in [
            ("requestId", "scenario.reply"),
            ("resultId", "scenario.wait-event"),
        ] {
            let mut scenario = load(&root.join("fixtures/correct-twice.yaml"))
                .unwrap()
                .cases
                .remove(0);
            let Wait::Events { values } = scenario.waits.get_mut("await-review").unwrap() else {
                unreachable!()
            };
            let duplicate = values[0][field].clone();
            values[2][field] = duplicate.clone();
            if field == "requestId" {
                let Reply::Success { success } =
                    &mut scenario.replies.get_mut("request-review").unwrap()[2]
                else {
                    unreachable!()
                };
                success[field] = duplicate.clone();
            }
            let finding = execute(&definition, &scenario)
                .err()
                .expect("a fresh revision still needs fresh review identities");
            assert_eq!(finding.code, code);
            assert!(!finding.message.contains(duplicate.as_str().unwrap()));
        }
    }

    #[test]
    fn correction_revision_wait_escalates_before_a_read_or_a_recheck() {
        let root = example("revise-application");
        let definition = Definition::load(&root).unwrap();
        let mut selected: Value = serde_json::from_str(&definition.snapshot().unwrap()).unwrap();
        selected["workflow"]["completionCutoffs"] = json!(["await-review"]);
        selected["workflow"]["steps"]["escalate"] = json!({"type":"finish","outcome":"late"});
        selected["workflow"]["outcomes"]["late"] = json!({"type":"null"});
        // The 30-second observation floor does not schedule another BReg
        // read. A deadline five minutes later still precedes the default poll.
        for (seconds, reads) in [(86400, 1), (86405, 2), (86700, 2)] {
            selected["workflow"]["serviceDeadline"] = json!({"seconds":seconds,"next":"escalate"});
            let definition = Definition::from_snapshot(&selected.to_string()).unwrap();
            let mut scenario = load(&root.join("fixtures/correct-twice.yaml"))
                .unwrap()
                .cases
                .remove(0);
            scenario.expect.messages = Some(vec![]);
            if reads == 2 {
                let replies = scenario.replies.get_mut("read-application").unwrap();
                let Reply::Success { success } = &replies[0] else {
                    unreachable!()
                };
                replies.insert(
                    1,
                    Reply::Success {
                        success: success.clone(),
                    },
                );
            }
            let report = execute(&definition, &scenario).unwrap();
            assert_eq!(report.outcome.as_deref(), Some("late"));
            assert_eq!(report.call_attempts["read-application"], reads);
            assert_eq!(report.call_attempts["request-review"], 1);
            assert_eq!(report.elapsed_seconds, seconds);
        }
    }

    #[test]
    fn cancel_after_an_unanswered_review_is_refused_on_every_visit() {
        let root = example("revise-application");
        let definition = Definition::load(&root).unwrap();
        // A second question follows a review that ends without an answer.
        let mut selected: Value = serde_json::from_str(&definition.snapshot().unwrap()).unwrap();
        let steps = &mut selected["workflow"]["steps"];
        steps["ask-again"] = steps["request-review"].clone();
        steps["ask-again"]["next"] = json!("await-again");
        steps["ask-again"]["input"] = json!({"fields":{
            "policy":{"type":"literal","value":{"id":"second-review"}},
            "subject":{"type":"step","step":"request-review","path":"/subject"},
            "requesterReference":{"type":"input","path":"/applicationId"},
            "context":{"type":"literal","value":{"mode":"submitted","snapshot":{}}}}});
        steps["await-again"] = steps["await-review"].clone();
        steps["await-again"]["completion"]["step"] = json!("ask-again");
        steps["await-again"]["next"] = json!("approved");
        steps["await-review"]["onTimeout"] = json!("ask-again");
        let definition = Definition::from_snapshot(&selected.to_string()).unwrap();
        for visits in [1, 2] {
            let mut scenario = load(&root.join("fixtures/correct-twice.yaml"))
                .unwrap()
                .cases
                .remove(0);
            let replies = scenario.replies.get_mut("request-review").unwrap();
            let Reply::Success { success } = &replies[visits - 1] else {
                unreachable!()
            };
            let mut success = success.clone();
            success["policy"]["id"] = json!("second-review");
            success["requestId"] = json!(uuid::Uuid::from_u128(99));
            scenario
                .replies
                .insert("ask-again".into(), vec![Reply::Success { success }]);
            let Wait::Events { values } = scenario.waits.get_mut("await-review").unwrap() else {
                unreachable!()
            };
            // The last review is decided only after its wait has ended.
            values.truncate(visits);
            values[visits - 1]["completedAt"] = json!("2026-12-29T09:00:00Z");
            if visits == 1 {
                let value = values.remove(0);
                scenario.waits.insert(
                    "await-review".into(),
                    Wait::Timed {
                        value,
                        at: None,
                        final_read_at: Some("2026-12-29T09:00:01Z".parse().unwrap()),
                    },
                );
            }
            scenario.waits.insert("await-again".into(), Wait::Cancel);
            let error = execute(&definition, &scenario)
                .err()
                .expect("the late review is still open");
            assert_eq!(error.code, "scenario.cancel-refused", "{visits}: {error:?}");
        }
    }

    #[test]
    fn unchanged_revision_cannot_mask_a_failed_recheck() {
        let root = example("revise-application");
        let definition = Definition::load(&root).unwrap();
        let mut scenario = load(&root.join("fixtures/correct-twice.yaml"))
            .unwrap()
            .cases
            .remove(0);
        scenario.expect.messages = Some(vec![]);
        let replies = scenario.replies.get_mut("read-application").unwrap();
        let Reply::Success { success } = &replies[0] else {
            unreachable!()
        };
        replies[1] = Reply::Success {
            success: success.clone(),
        };
        replies[2] = Reply::Refused {
            refused: "product-forbidden".into(),
        };
        let report = execute(&definition, &scenario).unwrap();
        assert_eq!(report.state, "refused");
        assert_eq!(report.call_attempts["read-application"], 3);
        assert_eq!(report.call_attempts["request-review"], 1);
        assert!(!report.call_attempts.contains_key("notify"));
    }

    #[test]
    fn successive_reviews_consume_distinct_replies_and_reject_a_stale_result() {
        let root = example("revise-application");
        let definition = Definition::load(&root).unwrap();
        let mut scenario = load(&root.join("fixtures/correct-twice.yaml"))
            .unwrap()
            .cases
            .remove(0);
        let report = run(&definition, &scenario).unwrap();
        assert_eq!(report.call_attempts["request-review"], 3);
        assert_eq!(report.call_attempts["notify"], 1);
        let Wait::Events { values } = scenario.waits.get_mut("await-review").unwrap() else {
            unreachable!()
        };
        values[2] = values[0].clone();
        assert_eq!(
            run(&definition, &scenario).err().unwrap().code,
            "scenario.wait-event"
        );
    }
}

impl FixtureSource {
    /// Check the event contract without authenticating a delivery or admitting a Run.
    /// The producer URI is bound in runtime configuration, outside an offline fixture.
    fn project(&self, definition: &Definition) -> Result<Value> {
        use registry_platform_hooks::{
            EnvelopeLimits, EventSubject, HookEnvelope, HookEnvelopeError,
        };

        let trigger = definition
            .workflow
            .event_triggers
            .get(self.trigger.as_str())
            .ok_or_else(|| {
                error(
                    "scenarios.unknown-reference",
                    "/source/trigger",
                    "This workflow does not declare the selected event trigger.",
                    "Choose a trigger from workflow.eventTriggers or supply input directly.",
                )
            })?;
        let invalid = || {
            error(
                "scenario.source-event",
                "/source/event",
                "The synthetic event does not match the selected trigger.",
                "Supply a record or proposal event with the declared type, dataschema and data.",
            )
        };
        if let Some(previous) = &self.comparison_events {
            if !(1..=255).contains(&previous.len())
                || previous.iter().any(|(id, fields)| {
                    !id.as_str().split_once('.').is_some_and(|(alias, name)| {
                        LocalId::new(alias).is_ok() && LocalId::new(name).is_ok()
                    }) || !(1..=64).contains(&fields.len())
                        || fields.iter().any(|(path, value)| {
                            !sample_pointer(path.as_str())
                                || value.trim().is_empty()
                                || value.len() > 256
                                || value.chars().any(char::is_control)
                        })
                })
            {
                return Err(error(
                    "scenario.source-event",
                    "/source/comparisonEvents",
                    "The comparison samples contain invalid event fields.",
                    "Keep only named synthetic fields from other start events.",
                ));
            }
        }
        let bytes = registry_platform_canonical_json::canonicalize_json(self.event.as_value())
            .map_err(|_| invalid())?;
        let envelope = HookEnvelope::from_canonical_bytes(&bytes, &EnvelopeLimits::default())
            .map_err(|failure| match failure {
                HookEnvelopeError::TimeNotNormalized { .. } => error(
                    "scenario.source-event",
                    "/source/event/time",
                    "The event time is not in the producer's UTC format.",
                    "Use Z and at most three fractional digits. Omit trailing fractional zeros.",
                ),
                _ => invalid(),
            })?;
        if envelope.event_type != trigger.event_type
            || envelope.dataschema != trigger.data_schema
            || matches!(envelope.subject, EventSubject::Release { .. })
        {
            return Err(invalid());
        }
        // Match live delivery: a fixture's 1.0 can become 1 on the wire.
        let value = serde_json::to_value(&envelope).map_err(|_| invalid())?;
        trigger.map(definition, &value).map_err(|refused| {
            if refused.code == "event-invalid" {
                invalid()
            } else {
                error(
                    "scenario.source-input",
                    "/source/event",
                    "The trigger could not produce a valid workflow input from this event.",
                    "Check the synthetic event and the trigger's input mapping against the workflow input schema.",
                )
            }
        })
    }
}

impl Scenario {
    /// Resolve and check the input that the first step will receive.
    pub fn start_input(&self, definition: &Definition) -> Result<Cow<'_, Value>> {
        let input = if let Some(source) = &self.source {
            Cow::Owned(source.project(definition)?)
        } else {
            definition
                .validate_input(&self.input)
                .map_err(|refused| match definition.input_refusal(&self.input) {
                    Some(detail) => CoordinatorError {
                        message: format!("the workflow input schema refuses the case input{detail}"),
                        ..refused
                    }
                    .at(SCENARIOS_FILE, "/input")
                    .suggest("Correct the case input, or the workflow input schema if the input is right."),
                    None => refused,
                })?;
            Cow::Borrowed(&self.input)
        };
        if self
            .expect
            .input
            .as_ref()
            .is_some_and(|expected| expected != input.as_ref())
        {
            return Err(error(
                "scenario.expectation",
                "/expect/input",
                "The workflow start input differs from the expected input.",
                "Compare expect.input with the direct input or the event trigger's input mapping.",
            ));
        }
        Ok(input)
    }
}

impl Scenario {
    /// The case with every reply cut as the worker cuts it, when an operation
    /// keeps only declared fields. `left_out` gets the fields that went.
    fn kept(
        &self,
        definition: &Definition,
        left_out: &mut BTreeMap<String, BTreeSet<String>>,
    ) -> Result<Option<Self>> {
        let flow = &definition.workflow;
        if flow
            .operations
            .values()
            .all(|operation| operation.keep.is_none())
        {
            return Ok(None);
        }
        let mut case = self.clone();
        let mut cut = |step: &str, replies_at: &str, replies: Vec<&mut Value>| -> Result<()> {
            let Some(Step::Call { call, .. }) = flow.steps.get(step) else {
                return Ok(());
            };
            let Some(declared) = &definition.operation_contract(call)?.declared_reply else {
                return Ok(());
            };
            let mut names = BTreeSet::new();
            for reply in replies {
                let cut = crate::kept::cut_and_name(declared, reply)
                    .and_then(|names| crate::kept::fits(reply).map(|()| names));
                names.extend(cut.map_err(|code| {
                    error(
                        "scenario.reply-output",
                        format!("/{replies_at}/{step}"),
                        format!("the declared part of a reply for step {step} is still too much for a Transform, so a real one ends with {code}"),
                        "Declare fewer fields, or use a smaller synthetic reply.",
                    )
                })?);
            }
            if !names.is_empty() {
                left_out.entry(step.to_owned()).or_default().extend(names);
            }
            Ok(())
        };
        for (step, replies) in &mut case.replies {
            // A command takes only a response reply. The check of the case
            // refuses a success there.
            let interprets = matches!(flow.steps.get(step),
                Some(Step::Call { call, .. }) if call.operation.interprets_response());
            let replies = replies
                .iter_mut()
                .filter_map(|reply| match reply {
                    Reply::Success { success } | Reply::Observed { success, .. } if !interprets => {
                        Some(success)
                    }
                    Reply::Response { response } => Some(response),
                    _ => None,
                })
                .collect();
            cut(step, "replies", replies)?;
        }
        for (step, wait) in &mut case.waits {
            let Some(Step::WaitFor { wait_for, .. }) = flow.steps.get(step) else {
                continue;
            };
            let replies = match wait {
                Wait::Observations { responses }
                | Wait::TimedObservations { responses, .. }
                | Wait::CancelAfterPending { responses } => responses.iter_mut().collect(),
                Wait::RepeatedObservations { visits } => visits.iter_mut().flatten().collect(),
                _ => continue,
            };
            cut(&wait_for.step, "waits", replies)?;
        }
        Ok(Some(case))
    }
}

/// Only a call that leads into its own bounded wait uses the wait's responses.
/// A direct read may use the same operation without selecting a completion.
fn poll_wait<'a>(definition: &'a Definition, step: &str) -> Option<&'a str> {
    let flow = &definition.workflow;
    let Step::Call { next, .. } = flow.steps.get(step)? else {
        return None;
    };
    let Step::WaitFor { wait_for, .. } = flow.steps.get(next)? else {
        return None;
    };
    (wait_for.step == step
        && matches!(
            flow.completion(wait_for)?.kind,
            CompletionKind::BoundedPoll { .. }
        ))
    .then_some(next)
}

fn unused_observation(responses: &str, index: usize) -> CoordinatorError {
    error(
        "scenario.wait-observation",
        format!("{responses}/{index}"),
        "The workflow does not make this read.",
        "Keep only responses for reads the workflow makes before the wait ends. Omit observations if the opening read never succeeds. For a retryable failure followed by a successful read, set recovery on the call step to retry-same.",
    )
}

/// One case run to its end, before the run is compared with its expectation.
#[cfg(test)]
fn execute(definition: &Definition, scenario: &Scenario) -> Result<ScenarioReport> {
    simulate(definition, scenario, &mut None)
}

/// Run one case to its end, and refuse a part of it that the run left unused.
/// `cause` keeps the first result whose recorded time leads to the other route
/// of its wait than the case expects.
fn simulate(
    definition: &Definition,
    scenario: &Scenario,
    cause: &mut Option<CoordinatorError>,
) -> Result<ScenarioReport> {
    match play(definition, scenario, cause)? {
        (_, Some(unused)) => Err(unused),
        (report, None) => Ok(report),
    }
}

/// The finished run, and the first part of the case that it left unused.
fn play(
    definition: &Definition,
    scenario: &Scenario,
    cause: &mut Option<CoordinatorError>,
) -> Result<(ScenarioReport, Option<CoordinatorError>)> {
    let mut left_out = BTreeMap::new();
    let cut = scenario.kept(definition, &mut left_out)?;
    let scenario = cut.as_ref().unwrap_or(scenario);
    let input = scenario.start_input(definition)?;
    let call_steps = || {
        definition
            .workflow
            .steps
            .iter()
            .filter(|(_, step)| matches!(step, Step::Call { .. }))
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    for (step, replies) in &scenario.replies {
        let call = match definition.workflow.steps.get(step) {
            Some(Step::Call { call, .. }) => call,
            _ => {
                definition.workflow.message_of(step).ok_or_else(|| {
                    error(
                        "scenario.reply-step",
                        format!("/replies/{step}"),
                        format!("replies name step {step}, which has no call, reminder or notice"),
                        format!(
                            "Give replies to a wait with a reminder or a notice, or to one of the call steps: {}.",
                            call_steps()
                        ),
                    )
                })?
            }
        };
        // Every synthetic success is held to the operation output, whether or
        // not this run consumes it.
        let operation = call.operation.as_str();
        let contract = definition.operation_contract(call)?;
        for (index, reply) in replies.iter().enumerate() {
            if matches!(reply, Reply::Success { .. } | Reply::Observed { .. }) {
                if let Some(wait) = poll_wait(definition, step) {
                    return Err(error(
                        "scenario.wait-observation",
                        format!("/replies/{step}/{index}"),
                        format!("The opening read for wait {wait} belongs in its observations."),
                        format!("Remove the success reply and supply the opening response as the first item in waits.{wait}.responses."),
                    ));
                }
            }
            // A command's result and refusal come only from its pinned
            // interpretation Transform, as every provider answer does at run
            // time, so a scenario cannot supply either directly.
            if call.operation.interprets_response()
                && matches!(reply, Reply::Success { .. } | Reply::DeclaredRefusal { .. })
            {
                return Err(error(
                    "scenario.reply",
                    format!("/replies/{step}/{index}"),
                    format!("step {step} calls {operation}, whose result and declared refusal come only from its interpret Transform"),
                    "Reply with type: response and a {status, body} value; the pinned interpret Transform produces the result.",
                ));
            }
            match reply {
                Reply::Observed { .. }
                    if index == 0 || !definition.workflow.correction_windows.contains_key(step) =>
                {
                    return Err(error(
                        "scenario.reply",
                        format!("/replies/{step}/{index}/at"),
                        "Only a repeated revision read has an observation time.",
                        "Remove at or put it on a correction read after the first review.",
                    ));
                }
                Reply::Success { success } | Reply::Observed { success, .. } => {
                    contract
                        .check_output(success)
                        .map_err(|violation| {
                            contract_error(
                                "scenario.reply-output",
                                format!("/replies/{step}/{index}/value{}", violation.path),
                                &violation,
                                &format!("in a success reply to step {step}, as the {operation} output declares; the synthetic value does not match"),
                                &format!("Correct the synthetic value so it satisfies the {operation} output."),
                            )
                        })?;
                }
                Reply::DeclaredRefusal { declared_refusal } => {
                    if contract.declared_refusal.is_none() {
                        return Err(error(
                            "scenario.reply",
                            format!("/replies/{step}/{index}"),
                            format!("step {step} calls {operation}, which cannot return a package-declared business refusal"),
                            "Use declared-refusal only for an operation that declares business refusals; use refused for an operational or authority refusal.",
                        ));
                    }
                    checked_refusal_output(
                        contract,
                        declared_refusal,
                        step,
                        &format!("/replies/{step}/{index}"),
                    )?;
                }
                Reply::Response { response } => {
                    if !call.operation.interprets_response() {
                        return Err(error(
                            "scenario.reply",
                            format!("/replies/{step}/{index}"),
                            format!("step {step} calls {operation}, which takes no provider response reply"),
                            "Use response only for external.command/v1 or service.invoke-function/v1; use success for this operation's output.",
                        ));
                    }
                    contract
                        .check_response(response)
                        .map_err(|violation| {
                            contract_error(
                                "scenario.reply-output",
                                format!("/replies/{step}/{index}/value{}", violation.path),
                                &violation,
                                &format!("in a response reply to step {step}, as its declared response schema requires; the synthetic response does not match"),
                                "Correct the synthetic response so it satisfies the operation's responseSchema.",
                            )
                        })?;
                    if let Some((status, action)) = uninterpreted_status(response) {
                        return Err(error(
                            "scenario.reply",
                            format!("/replies/{step}/{index}/value/status"),
                            format!("the response reply to step {step} has status {status}, which {operation} never hands to its interpret Transform"),
                            action,
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    for (step, recovery) in &scenario.recovery {
        let Some(Step::Call { call, .. }) = definition.workflow.steps.get(step) else {
            return Err(error(
                "scenario.recovery",
                format!("/recovery/{step}"),
                format!("recovery names step {step}, which is not a call step"),
                format!("Give recovery only to call steps: {}.", call_steps()),
            ));
        };
        if matches!(recovery, Recovery::Reconcile) && !call.operation.supports_read_receipt() {
            return Err(error(
                "scenario.recovery",
                format!("/recovery/{step}"),
                format!(
                    "step {step} calls {}, which has no read receipt to reconcile against",
                    call.operation.as_str()
                ),
                "Use retry-same for this step, or remove its recovery.",
            ));
        }
    }
    for (step, wait) in &scenario.waits {
        let Some(Step::WaitFor { wait_for, .. }) = definition.workflow.steps.get(step) else {
            return Err(error(
                "scenario.wait-step",
                format!("/waits/{step}"),
                format!("waits name step {step}, which is not a wait-for step"),
                wait_steps_action(definition, "State waits only for wait-for steps"),
            ));
        };
        // Poll results and pending final reads must come from the same
        // interpreter and subject checks as a live observation. A typed
        // terminal value alone cannot demonstrate either.
        let poll = matches!(
            definition.completion(wait_for)?.kind,
            CompletionKind::BoundedPoll { .. }
        );
        let observations = matches!(
            wait,
            Wait::Observations { .. }
                | Wait::RepeatedObservations { .. }
                | Wait::TimedObservations { .. }
                | Wait::CancelAfterPending { .. }
        );
        if poll && !observations {
            return Err(report_observations_required(
                step,
                format!("/waits/{step}/type"),
            ));
        }
        if !poll && matches!(wait, Wait::CancelAfterPending { .. }) {
            return Err(error(
                "scenario.wait",
                format!("/waits/{step}/responses"),
                "This wait does not poll an external source.",
                "Remove responses to cancel this wait.",
            ));
        }
        // Every stated event is held to its contract, whether or not this
        // run reaches the wait.
        if let Wait::Event { value } | Wait::Timed { value, .. } = wait {
            check_event(
                definition,
                step,
                wait_for,
                value,
                format!("/waits/{step}/value"),
            )?;
        }
        if let Wait::Events { values } = wait {
            if !(1..=MAX_REPLIES_PER_STEP).contains(&values.len())
                || !definition.workflow.repeats(step)
            {
                return Err(error(
                    "scenario.wait",
                    format!("/waits/{step}/values"),
                    "Successive results require a question that a correction repeats and one to eight events.",
                    "Supply one event per visit or use a single event for a one-time wait.",
                ));
            }
            for value in values {
                check_event(
                    definition,
                    step,
                    wait_for,
                    value,
                    format!("/waits/{step}/value"),
                )?;
            }
        }
        if let Wait::RepeatedObservations { visits } = wait {
            if !(1..=MAX_REPLIES_PER_STEP).contains(&visits.len())
                || !definition.workflow.repeats(step)
            {
                return Err(error(
                    "scenario.wait",
                    format!("/waits/{step}/visits"),
                    "Visits require a report that a correction reads again and one to eight lists.",
                    "Supply one list per visit or use responses for a one-time wait.",
                ));
            }
        }
    }
    let deadline = definition.deadline_at(scenario.admitted_at)?;
    let mut service_deadline = definition.service_deadline_at(scenario.admitted_at)?;
    let on_service_deadline = definition
        .workflow
        .service_deadline
        .as_ref()
        .map(|deadline| deadline.next.as_str());
    let mut now = scenario.admitted_at;
    let mut step = definition.workflow.start.clone();
    let mut outputs = BTreeMap::new();
    let mut review_ids = crate::definition::ReviewIdentities::default();
    let mut commands: BTreeMap<String, CallRequest> = BTreeMap::new();
    let mut reads = scenario
        .expect
        .reads
        .as_ref()
        .map(|list| list.iter().enumerate());
    let mut messages = scenario
        .expect
        .messages
        .as_ref()
        .map(|list| list.iter().enumerate());
    let mut visits = BTreeMap::<String, usize>::new();
    let mut report = ScenarioReport {
        name: scenario.name.clone(),
        path: Vec::new(),
        state: "running".into(),
        outcome: None,
        output: None,
        elapsed_seconds: 0,
        call_attempts: BTreeMap::new(),
        frozen_commands: 0,
        reminders: Vec::new(),
        follow_up: None,
        last_days: Vec::new(),
        left_out,
    };
    report.starts_limit(definition, None, scenario.admitted_at)?;
    'execution: for _ in 0..=64 {
        if now >= deadline {
            report.state = "deadline-exceeded".into();
            break;
        }
        if cause.is_none()
            && scenario.expect.state == "deadline-exceeded"
            && scenario.expect.path == report.path
        {
            *cause = Some(error(
                "scenario.expectation",
                stop_pointer(scenario, &report.path),
                "The route continued before the procedure reached its deadline.",
                "Predict the result of this activity, or check the time spent before it.",
            ));
        }
        report.path.push(step.clone());
        let visit = *visits
            .entry(step.clone())
            .and_modify(|v| *v += 1)
            .or_default();
        match definition.workflow.steps.get(&step).ok_or_else(|| {
            error(
                "scenario.step",
                "",
                format!("the run reached step {step}, which the workflow does not declare"),
                "Run check on the project; a checked workflow names only declared steps.",
            )
        })? {
            Step::WaitUntil { next, .. } => {
                let authored =
                    parse_timestamp(&definition.evaluate_synthetic(&step, &input, &outputs)?)?;
                let due = now.max(authored).min(deadline);
                // As at run time, the service deadline takes the route only
                // when it falls at or before the wait's authored instant.
                if let (Some(at), Some(target)) = (
                    service_deadline.filter(|at| *at <= authored),
                    on_service_deadline,
                ) {
                    now = now.max(at);
                    step = target.to_owned();
                    service_deadline = None;
                } else {
                    now = due;
                    step = next.clone();
                }
            }
            Step::WaitFor {
                wait_for,
                next,
                on_timeout,
                on_cancel,
                ..
            } => {
                let step_timeout = definition.wait_ends_at(&step, now)?;
                report.starts_limit(definition, Some(&step), now)?;
                let service_timeout = service_deadline.filter(|at| *at <= step_timeout);
                let timeout_at = service_timeout.unwrap_or(step_timeout).max(now);
                let timeout_route = on_service_deadline
                    .filter(|_| service_timeout.is_some())
                    .or(on_timeout.as_deref());
                // A case without waits is refused at the case itself.
                let at = if scenario.waits.is_empty() {
                    ""
                } else {
                    "/waits"
                };
                let wait = scenario.waits.get(&step).ok_or_else(|| {
                    if poll_wait(definition, &wait_for.step).is_some() {
                        return report_observations_required(&step, at);
                    }
                    error(
                        "scenario.wait",
                        at,
                        format!("the run reached wait step {step}, which this case states no event or timeout for"),
                        format!("Add waits.{step} with the event this wait receives ({{type: event, value: ...}}) or {{type: timeout}}."),
                    )
                })?;
                // Only a successful pending observation can trigger a reminder.
                // An event visible at that instant, either deadline or an outage
                // through the final read suppresses the submission.
                let mut remind_if_pending = |until: DateTime<Utc>| -> Result<DateTime<Utc>> {
                    let Some(reminder) = definition.workflow.reminders.get(&step) else {
                        return Ok(now);
                    };
                    if until <= now {
                        return Ok(now);
                    }
                    let after = reminder.after_seconds;
                    let due = now + chrono::Duration::seconds(i64::from(reminder_read(after)));
                    let pending = due < until.min(timeout_at).min(deadline);
                    if pending {
                        definition.evaluate_reminder(&step, &input, &outputs, true)?;
                        report.submit_reminder(scenario, &step, visit, due)?;
                    }
                    Ok(now
                        + chrono::Duration::seconds(
                            next_review_read(pending.then_some(after)) as i64
                        ))
                };
                match wait {
                    Wait::Events { .. } | Wait::Event { .. } | Wait::Timed { .. } => {
                        let value = match wait {
                            Wait::Event { value } | Wait::Timed { value, .. } if visit == 0 => {
                                Some(value)
                            }
                            Wait::Events { values } => values.get(visit),
                            _ => None,
                        }
                        .ok_or_else(|| {
                            error(
                                "scenario.wait",
                                format!("/waits/{step}"),
                                "A repeated question has no result for this visit.",
                                "Use type events and supply a result in values for each visit.",
                            )
                        })?;
                        let (at, final_read_at) = match wait {
                            Wait::Timed {
                                at, final_read_at, ..
                            } => (*at, *final_read_at),
                            _ => (None, None),
                        };
                        let final_read = final_read_at.unwrap_or(timeout_at);
                        if final_read < timeout_at {
                            return Err(error("scenario.wait",format!("/waits/{step}/finalReadAt"),
                                "The final read occurs before this wait would time out.",
                                "Set finalReadAt to the timeout instant or later, or omit it for ordinary delivery."));
                        }
                        let completed = if definition.workflow.completion_cutoffs.contains(&step) {
                            Some(parse_timestamp(&value["completedAt"])?)
                        } else {
                            None
                        };
                        let available = at.or(completed).unwrap_or(now);
                        if completed.is_some_and(|instant| instant > available) {
                            return Err(error(
                                "scenario.wait",
                                format!("/waits/{step}/at"),
                                "The result cannot be available before the decision.",
                                "Set at to the completedAt instant or later.",
                            ));
                        }
                        let earliest_read = if final_read_at.is_none() {
                            remind_if_pending(available)?
                        } else {
                            now
                        };
                        let final_read = final_read.max(earliest_read);
                        now = final_read_at
                            .unwrap_or(available.min(timeout_at).max(earliest_read))
                            .min(deadline);
                        // Even an unused sample must match this request and visit.
                        // Only an actual read requires the result to remain available.
                        let observed = now < deadline && available <= final_read;
                        correlate(
                            definition,
                            &step,
                            wait_for,
                            value,
                            &outputs,
                            observed.then_some(now),
                            matches!(wait, Wait::Events { .. }).then_some(visit),
                        )?;
                        if now >= deadline {
                            report.state = "deadline-exceeded".into();
                            break;
                        }
                        if observed {
                            // As at run time, only a result the wait uses
                            // spends its identity.
                            let mut used = review_ids.clone();
                            if !definition.workflow.record_review_identity(
                                definition.workflow.answer_step(&step),
                                value,
                                &mut used,
                            ) {
                                return Err(error(
                                    "scenario.wait-event",
                                    format!("/waits/{step}"),
                                    "The review result has an invalid or previously used identity.",
                                    "Supply a fresh resultId for each review.",
                                ));
                            }
                            if completed.is_none_or(|instant| {
                                instant <= service_timeout.unwrap_or(step_timeout)
                            }) {
                                if completed.is_some() && cause.is_none() {
                                    *cause = check_timing(
                                        scenario,
                                        &report.path,
                                        (Some(next.as_str()), timeout_route),
                                        "The result was recorded in time, so the case does not follow the timeout.",
                                        "Expect the recorded result, or shorten this wait.",
                                    );
                                }
                                review_ids = used;
                                outputs.insert(
                                    definition.workflow.answer_step(&step).to_owned(),
                                    value.clone(),
                                );
                                step = next.clone();
                                continue;
                            }
                        }
                    }
                    Wait::Observations { .. }
                    | Wait::RepeatedObservations { .. }
                    | Wait::CancelAfterPending { .. }
                    | Wait::TimedObservations { .. } => {
                        let (responses, pointer) = match wait {
                            Wait::RepeatedObservations { visits } => {
                                let responses = visits.get(visit).ok_or_else(|| {
                                    error(
                                        "scenario.wait",
                                        format!("/waits/{step}/visits"),
                                        "This report has no responses for a later visit.",
                                        "Add the responses that each visit receives.",
                                    )
                                })?;
                                (responses, format!("/waits/{step}/visits/{visit}"))
                            }
                            Wait::Observations { responses }
                            | Wait::CancelAfterPending { responses }
                            | Wait::TimedObservations { responses, .. }
                                if visit == 0 =>
                            {
                                (responses, format!("/waits/{step}/responses"))
                            }
                            _ => {
                                return Err(error(
                                    "scenario.wait",
                                    format!("/waits/{step}"),
                                    "A correction reads this report again, and the case has responses for one visit.",
                                    "Replace responses with visits, and give each visit its own list.",
                                ))
                            }
                        };
                        let cancelling = matches!(wait, Wait::CancelAfterPending { .. });
                        let require_final_read =
                            definition.workflow.completion_cutoffs.contains(&step)
                                || definition
                                    .workflow
                                    .observation_checks
                                    .contains_key(&wait_for.step);
                        let final_read_at = match wait {
                            Wait::TimedObservations { .. } if !require_final_read => {
                                return Err(error(
                                    "scenario.wait",
                                    format!("/waits/{step}/finalReadAt"),
                                    format!("Wait {step} has no final read at timeout."),
                                    "Remove finalReadAt and give responses in polling order.",
                                ));
                            }
                            Wait::TimedObservations { .. } if responses.len() == 1 => {
                                return Err(error(
                                    "scenario.wait-observation",
                                    format!("/waits/{step}/finalReadAt"),
                                    "The opening read starts the timer and cannot be the delayed final read.",
                                    "Supply a pending opening response before the final response, or remove finalReadAt.",
                                ));
                            }
                            Wait::TimedObservations { final_read_at, .. }
                                if *final_read_at < timeout_at =>
                            {
                                return Err(error("scenario.wait",format!("/waits/{step}/finalReadAt"),
                                    "The final read occurs before this wait would time out.",
                                    "Set finalReadAt to the timeout instant or later, or omit it for ordinary polling."));
                            }
                            Wait::TimedObservations { final_read_at, .. } => Some(*final_read_at),
                            _ => None,
                        };
                        let completion = definition.completion(wait_for)?;
                        let CompletionKind::BoundedPoll {
                            interval_seconds, ..
                        } = &completion.kind
                        else {
                            return Err(error("scenario.wait", format!("/waits/{step}"), "raw observations require a bounded-poll completion", "Use an authoritative event value for this completion, or select a bounded-poll completion."));
                        };
                        if responses.is_empty() || responses.len() > 128 {
                            return Err(error(
                                "scenario.wait",
                                pointer,
                                "expected one to 128 synthetic observations",
                                "Supply one to 128 bounded response objects.",
                            ));
                        }
                        let command = commands.get(&wait_for.step).ok_or_else(|| {
                            error(
                                "scenario.wait",
                                format!("/waits/{step}"),
                                "the accepted read command is unavailable",
                                "Make the accepted read call dominate this wait.",
                            )
                        })?;
                        let Some(Step::Call { call, .. }) =
                            definition.workflow.steps.get(&wait_for.step)
                        else {
                            unreachable!("the completion names a call");
                        };
                        let contract = definition.operation_contract(call)?;
                        let mut terminal = None;
                        let mut samples = responses.iter().enumerate();
                        for (index, response) in samples.by_ref() {
                            let last = index + 1 == responses.len();
                            if let Some(at) = final_read_at.filter(|_| last) {
                                if at < now {
                                    return Err(error(
                                        "scenario.wait",
                                        format!("/waits/{step}/finalReadAt"),
                                        "The final read occurs before the next poll is due.",
                                        "Allow at least one polling interval after the previous read, or omit finalReadAt.",
                                    ));
                                }
                                now = at;
                            }
                            if now >= deadline {
                                return Err(unused_observation(&pointer, index));
                            }
                            contract.check_output(response).map_err(|violation| contract_error("scenario.wait-observation", format!("{pointer}/{index}{}", violation.path), &violation,
                                "in the synthetic polling response; it does not match the resolved Operation output", "Correct this response to satisfy the resolved Operation output schema."))?;
                            if index == 0 {
                                // A later mapping may still reference the call's raw output.
                                // Polls reuse this command and never replace that first output.
                                outputs.insert(wait_for.step.clone(), response.clone());
                                *report
                                    .call_attempts
                                    .entry(wait_for.step.clone())
                                    .or_default() += 1;
                            }
                            match crate::completion::interpret_poll(definition, command, wait_for, response.clone(), true, &outputs) {
                                crate::protocol::CompletionObservation::Settled(value) => {
                                    if cancelling {
                                        return Err(error("scenario.wait-observation", format!("{pointer}/{index}"),
                                            "A settled wait cannot be cancelled.",
                                            "Stop after a pending response or use type: observations to check the settled result."));
                                    }
                                    terminal = Some(value);
                                    break;
                                },
                                crate::protocol::CompletionObservation::Pending { .. } => {
                                    if now >= timeout_at {
                                        break;
                                    }
                                    // Cancel while parked, before scheduling the next poll.
                                    if cancelling && last {
                                        break;
                                    }
                                    let due = now + chrono::Duration::seconds(i64::from(*interval_seconds));
                                    // An ordinary poll cannot begin a new read at either cutoff.
                                    if !require_final_read && due >= timeout_at {
                                        now = timeout_at.min(deadline);
                                        break;
                                    }
                                    // A required final read still respects the polling interval.
                                    // Only the run deadline can end the wait without that read.
                                    if due >= deadline {
                                        now = deadline;
                                        break;
                                    }
                                    if !last {
                                        now = due;
                                    }
                                },
                                _ => return Err(error("scenario.wait-observation", format!("{pointer}/{index}"), "the pinned polling interpretation did not establish a valid observation", "Correct the interpretation Transform and response correlation under the named completion contract.")),
                            }
                        }
                        if let Some((index, _)) = samples.next() {
                            return Err(unused_observation(&pointer, index));
                        }
                        if cancelling {
                            if now >= timeout_at.min(deadline) {
                                return Err(error(
                                    "scenario.wait-observation",
                                    pointer,
                                    "The wait ended before cancellation.",
                                    "Stop after a pending response before the deadline.",
                                ));
                            }
                        } else if let Some(value) = terminal {
                            check_event(
                                definition,
                                &step,
                                wait_for,
                                &value,
                                format!("/waits/{step}/value"),
                            )?;
                            outputs.insert(step.clone(), value);
                            step = next.clone();
                            continue;
                        } else if now < timeout_at.min(deadline) {
                            let action = if require_final_read {
                                "Add observations through a terminal result or a pending response at the final check."
                            } else {
                                "Add observations through a terminal result or the last poll before timeout."
                            };
                            return Err(error(
                                "scenario.wait-observation",
                                pointer,
                                "the observations end while the completion is pending",
                                action,
                            ));
                        }
                    }
                    Wait::Timeout => now = remind_if_pending(timeout_at)?,
                    Wait::Cancel => {}
                }
                if matches!(wait, Wait::Cancel | Wait::CancelAfterPending { .. }) {
                    match on_cancel {
                        // The operator's cancel wins over the service
                        // deadline, as at run time.
                        Some(route) => {
                            service_deadline = None;
                            step = route.clone();
                            continue;
                        }
                        None => {
                            if definition.workflow.cancel_leaves_review_open(
                                None,
                                &outputs,
                                &review_ids,
                            ) {
                                return Err(error(
                                    "scenario.cancel-refused",
                                    format!("/waits/{step}"),
                                    "A review is still open and no onCancel route withdraws it, so the cancel is refused.",
                                    "Answer the wait, let it time out, or add an onCancel route that withdraws the request.",
                                ));
                            }
                            report.state = "cancelled".into();
                            break;
                        }
                    }
                }
                // No qualifying event by the last read. An outage can
                // delay that read without extending the decision cutoff.
                now = timeout_at.max(now).min(deadline);
                if cause.is_none()
                    && now < deadline
                    && definition.workflow.completion_cutoffs.contains(&step)
                    && matches!(
                        wait,
                        Wait::Event { .. } | Wait::Events { .. } | Wait::Timed { .. }
                    )
                {
                    *cause = check_timing(
                        scenario,
                        &report.path,
                        (timeout_route, Some(next.as_str())),
                        "The result was recorded after this wait ended, so the case follows the timeout.",
                        "Expect the timeout, or allow a longer wait.",
                    );
                }
                match timeout_route {
                    Some(target) if now < deadline => {
                        step = target.to_owned();
                        if service_timeout.is_some() {
                            service_deadline = None;
                        }
                    }
                    _ => {
                        report.state = if now >= deadline {
                            "deadline-exceeded"
                        } else {
                            "timed-out"
                        }
                        .into();
                        break;
                    }
                }
            }
            Step::Choose { cases, .. } => {
                let choice = definition.evaluate_synthetic(&step, &input, &outputs)?;
                step = choice
                    .as_str()
                    .and_then(|label| cases.get(label))
                    .ok_or_else(|| {
                        error(
                            "scenario.branch",
                            "",
                            format!(
                                "step {step} chose a value of class {}, which is not one of its case labels",
                                class(&choice)
                            ),
                            format!("Return one of the case labels of step {step}."),
                        )
                    })?
                    .clone();
            }
            Step::Finish { finish, output, .. } => {
                let result = match output {
                    Some(_) => definition.evaluate_synthetic(&step, &input, &outputs)?,
                    None => {
                        definition
                            .validate_outcome(finish, &Value::Null)
                            .map_err(|refused| {
                                CoordinatorError {
                                    message: format!("step {step} finishes without an output, and the {finish} outcome schema refuses null"),
                                    ..refused
                                }
                                .at("workflow.yaml", format!("steps.{step}.finish"))
                                .suggest(format!("Give step {step} an output that satisfies the {finish} outcome schema, or declare that outcome as type null."))
                            })?;
                        Value::Null
                    }
                };
                report.state = "completed".into();
                report.outcome = Some(finish.clone());
                report.output = Some(result);
                report.follow_up = definition
                    .workflow
                    .follow_up
                    .get(&step)
                    .map(|work| work.office.clone());
                break;
            }
            Step::Call {
                call,
                next,
                on_failure,
                on_declared_refusal,
                result_of,
                ..
            } => {
                // Re-entering the source read parks a revision wait. Even
                // when a timely decision won the final read, the service
                // deadline can already be due before a new revision check.
                let revision_wait = definition
                    .workflow
                    .corrections()
                    .find(|route| route[0] == step && outputs.contains_key(route[1]));
                let window = revision_wait
                    .and_then(|[_, _, wait, _]| {
                        definition
                            .workflow
                            .correction_windows
                            .get(&step)
                            .map(|window| (window, wait))
                    })
                    .map(|(window, wait)| {
                        let requested = parse_timestamp(&outputs[wait]["completedAt"])?;
                        let cutoff = requested
                            + chrono::Duration::seconds(i64::from(window.timeout_seconds));
                        Ok((window, requested, cutoff))
                    })
                    .transpose()?;
                let service_limit = service_deadline
                    .filter(|due| window.is_none_or(|(_, _, cutoff)| *due <= cutoff));
                if revision_wait.is_some() && service_limit.is_some_and(|due| now >= due) {
                    if let Some(target) = on_service_deadline {
                        service_deadline = None;
                        step = target.to_owned();
                        continue;
                    }
                }
                // The wait tells the applicant once, before its first read.
                if let Some((window, notice, cutoff)) = window
                    .and_then(|(window, _, cutoff)| Some((window, window.notice.as_ref()?, cutoff)))
                {
                    let round = revision_wait
                        .and_then(|route| review_ids.used.get(route[1]))
                        .map_or(1, BTreeSet::len);
                    let told = report
                        .reminders
                        .iter()
                        .any(|sent| sent.step == window.step && sent.visit == round);
                    if !told && now < cutoff.min(deadline).min(service_limit.unwrap_or(deadline)) {
                        let value = definition.evaluate_notice(&step, &input, &outputs, true)?;
                        expect_request(
                            "messages",
                            &mut messages,
                            &window.step,
                            &notice.call.connection,
                            &value,
                        )?;
                        report.submit_reminder(scenario, &window.step, round - 1, now)?;
                    }
                }
                let value = definition.evaluate_synthetic(&step, &input, &outputs)?;
                let operation = call.operation.as_str();
                let contract = definition.operation_contract(call)?;
                contract
                    .check_input(&value)
                    .map_err(|violation| {
                        contract_error(
                            "scenario.call-input",
                            String::new(),
                            &violation,
                            &format!("in the input step {step} computes, as the {operation} input declares; the computed input does not match"),
                            &format!("Correct the steps.{step}.input mapping, or the scenario data it reads, so the computed input satisfies the {operation} input."),
                        )
                    })?;
                if let Some(refusal) = definition
                    .workflow
                    .question_refusal(&step, &value, &outputs)
                {
                    let mut refused = error(
                        "scenario.call-input",
                        format!("/replies/{step}"),
                        refusal.message,
                        refusal.repair,
                    );
                    let first = definition.workflow.asked_before(&step, &value, &outputs);
                    refused.refusal_detail = first.map(|first| {
                        Box::new(RefusalDetail::AskedAgain {
                            step: step.clone(),
                            first: first.to_owned(),
                        })
                    });
                    return Err(refused);
                }
                if !definition.workflow.review_capacity(&step, &review_ids) {
                    return Err(error(
                        "scenario.reply",
                        format!("/replies/{step}"),
                        format!(
                            "This step has reached the limit of {} distinct reviews.",
                            crate::definition::MAXIMUM_REVIEWS_PER_STEP
                        ),
                        "End the correction procedure before submitting another review.",
                    ));
                }
                let command = CallRequest {
                    connection: call.connection.clone(),
                    operation: call.operation,
                    operation_contract: definition.workflow.operation(call).action.clone(),
                    input: value,
                    idempotency_key: if call.operation.requires_key() {
                        Some(format!(
                            "scenario-{}",
                            registry_platform_config::sha256_uri(
                                format!(
                                    "{}\0{}\0{}\0{visit}",
                                    scenario.name, step, definition.digest
                                )
                                .as_bytes()
                            )
                        ))
                    } else {
                        None
                    },
                };
                // Check the mapped request once, before any recovery or
                // observation reuses it. Never retain it in the case report.
                let expected = match command.operation {
                    crate::protocol::Operation::ExternalGet => Some(("reads", &mut reads)),
                    crate::protocol::Operation::SubmitMessage => Some(("messages", &mut messages)),
                    _ => None,
                };
                if let Some((kind, requests)) = expected {
                    expect_request(kind, requests, &step, &command.connection, &command.input)?;
                }
                commands.insert(step.clone(), command.clone());
                let start = report.call_attempts.get(&step).copied().unwrap_or_default();
                // The wait consumes the successful opening read as its first
                // observation. A failure here takes the ordinary call path,
                // and a later visit needs a reply only for another failure.
                if scenario
                    .replies
                    .get(&step)
                    .is_none_or(|replies| (1..=start).contains(&replies.len()))
                    && poll_wait(definition, &step).is_some()
                {
                    step = next.clone();
                    continue;
                }
                let replayed = || {
                    error(
                        "scenario.command",
                        "",
                        format!("the frozen command of step {step} could not be replayed unchanged"),
                        "Report this Coordinator defect with the project; a frozen command never changes between replies.",
                    )
                };
                // Keep this value for every recovery reply: mapping evaluation and
                // authority selection never run again for a prepared mutation.
                let frozen = serde_json::to_vec(&command).map_err(|_| replayed())?;
                if command.operation.has_dispatch_risk() {
                    report.frozen_commands += 1;
                }
                let replies = scenario.replies.get(&step).ok_or_else(|| {
                    error(
                        "scenario.reply",
                        "/replies",
                        no_replies(&step),
                        format!(
                            "Add replies.{step} with the replies this call receives in this case."
                        ),
                    )
                })?;
                let recovery = scenario.recovery.get(&step);
                let mut prior_unknown = false;
                let mut completion = None;
                if let Some((window, _, _)) = window.filter(|_| start >= replies.len()) {
                    return Err(error(
                        "scenario.reply",
                        format!("/replies/{step}"),
                        "The reads end while the correction is outstanding.",
                        format!("Add a later read with at. An answer needs a newer revision, a submitted {} and a {} between the changes request and that read.",
                            window.status_field, window.submitted_at_field),
                    ));
                }
                if start >= replies.len() {
                    return Err(error(
                        "scenario.reply",
                        format!("/replies/{step}"),
                        "A repeated call has no reply for this visit.",
                        "Add a reply for each call and recovery attempt.",
                    ));
                }
                for (index, reply) in replies.iter().enumerate().skip(start) {
                    let at = format!("/replies/{step}/{index}");
                    if command.operation.is_evaluation()
                        && matches!(reply, Reply::ReceiptExpired { .. })
                    {
                        return Err(error(
                            "scenario.reply",
                            at,
                            format!("step {step} calls {operation}, an evaluation without a receipt, so it cannot reply receipt-expired"),
                            "Use an uncertain, retryable, refused or success reply for this step.",
                        ));
                    }
                    if index > start && recovery.is_none() {
                        return Err(error(
                            "scenario.recovery",
                            at,
                            format!("step {step} has a reply after its first, and no recovery to consume it"),
                            format!("Add recovery.{step} (retry-same or reconcile), or keep only the first reply."),
                        ));
                    }
                    if index > start
                        && prior_unknown
                        && !command.operation.can_retry_after_unknown()
                        && !matches!(recovery, Some(Recovery::Reconcile))
                    {
                        return Err(error(
                            "scenario.recovery",
                            at,
                            format!("step {step} calls {operation}, which holds the run after an uncertain reply, so no later command reply is consumed"),
                            "End the replies at the uncertain one, or use reconcile when the operation exposes an authoritative original-command receipt.",
                        ));
                    }
                    // Receipt observation can resolve an unknown mutation,
                    // never create success after a definite retryable rejection.
                    if index > start
                        && matches!(recovery, Some(Recovery::Reconcile))
                        && (!command.operation.supports_read_receipt() || !prior_unknown)
                    {
                        return Err(error(
                            "scenario.recovery",
                            at,
                            format!("reconcile at step {step} observes an uncertain command, and no reply before this one was uncertain"),
                            "Use retry-same after a retryable reply, or make an earlier reply uncertain.",
                        ));
                    }
                    let same: CallRequest =
                        serde_json::from_slice(&frozen).map_err(|_| replayed())?;
                    if same.operation != command.operation
                        || same.input != command.input
                        || same.idempotency_key != command.idempotency_key
                    {
                        return Err(replayed());
                    }
                    if let Reply::Observed { at: observed, .. } = reply {
                        if window.is_none() || *observed < now {
                            return Err(error("scenario.reply",format!("{at}/at"),
                                "The revision read is outside a correction or before the next permitted poll.",
                                "Use a time at or after the next permitted check of this correction."));
                        }
                        now = (*observed)
                            .min(deadline)
                            .min(service_limit.unwrap_or(deadline));
                        if now >= deadline {
                            report.state = "deadline-exceeded".into();
                            break 'execution;
                        }
                        if service_limit == Some(now) {
                            step = on_service_deadline.expect("checked deadline").to_owned();
                            service_deadline = None;
                            continue 'execution;
                        }
                    }
                    *report.call_attempts.entry(step.clone()).or_default() += 1;
                    // A provider response reaches the run only through the
                    // operation's pinned interpretation, as at run time.
                    let interpreted;
                    let reply = match reply {
                        Reply::Response { response } => {
                            interpreted =
                                interpreted_reply(crate::external_http::interpret_command(
                                    definition,
                                    call,
                                    &command.input,
                                    response.clone(),
                                    true,
                                ));
                            &interpreted
                        }
                        reply => reply,
                    };
                    match reply {
                        Reply::Success { success: value }
                        | Reply::Observed { success: value, .. } => {
                            if call.operation == crate::protocol::Operation::SubmitReviewRequest {
                                check_review_receipt(&step, &command.input, &at, value)?;
                            }
                            if call.operation == crate::protocol::Operation::RequestEvidence {
                                // The only permitted consumer is the immediate choice.
                                // Verification can take time but cannot rewind the clock.
                                let instant = |field: &str| {
                                    parse_timestamp(&value[field]).map_err(|_| error(
                                        "scenario.reply-output",
                                        format!("{at}/value/{field}"),
                                        format!("The Evidence receipt needs a valid {field} instant."),
                                        "Supply an RFC 3339 timestamp with a UTC offset.",
                                    ))
                                };
                                let verified = instant("verifiedAt")?;
                                let usable_until = instant("usableUntil")?;
                                if now.max(verified) >= usable_until {
                                    return Err(error(
                                        "scenario.reply-output",
                                        format!("{at}/value/usableUntil"),
                                        "The Evidence receipt has expired before the choice can use it.",
                                        "Supply a receipt usable beyond both verifiedAt and the current virtual time.",
                                    ));
                                }
                                now = now.max(verified).min(deadline);
                            }
                            if !definition
                                .workflow
                                .record_read_matches(&step, &command, value, &outputs)
                            {
                                return Err(error("scenario.reply",at,
                                    "The read returned a different record or an invalid or earlier revision.",
                                    "Use the requested recordId throughout the reply and the current BReg revision."));
                            }
                            if let Some(read) = definition.workflow.unchanged_records.get(&step) {
                                if !outputs.get(read).is_some_and(|record| {
                                    definition
                                        .workflow
                                        .target_receipt_matches(call, record, value)
                                }) {
                                    return Err(error(
                                        "scenario.reply",
                                        at,
                                        "The Action receipt does not confirm the next revision of the reviewed record.",
                                        "Check the Action, record type, record ID and resulting revision.",
                                    ));
                                }
                            }
                            let answer = result_of
                                .as_deref()
                                .zip(crate::worker::answer_before_withdrawal(value));
                            if let Some((wait, answer)) = answer {
                                let Some(Step::WaitFor {
                                    wait_for,
                                    next: answered,
                                    ..
                                }) = definition.workflow.steps.get(wait)
                                else {
                                    return Err(replayed());
                                };
                                // The office answered first: the answer meets
                                // every rule it would meet at its wait.
                                let place = format!("{at}/value/result");
                                check_event(definition, wait, wait_for, answer, place.clone())?;
                                correlate_review(
                                    definition,
                                    wait,
                                    &wait_for.step,
                                    answer,
                                    &outputs,
                                    Some(now),
                                    &place,
                                )?;
                                if parse_timestamp(&answer["completedAt"])? > now {
                                    return Err(error(
                                        "scenario.wait-event",
                                        format!("{place}/completedAt"),
                                        "The reply to a withdrawal cannot hold a decision that the office makes later.",
                                        "Set completedAt to the time of the withdrawal or earlier.",
                                    ));
                                }
                                if !definition.workflow.record_review_identity(
                                    wait,
                                    answer,
                                    &mut review_ids,
                                ) {
                                    return Err(error(
                                        "scenario.wait-event",
                                        place,
                                        "The review result has an invalid or previously used identity.",
                                        "Supply a fresh resultId for each review.",
                                    ));
                                }
                                outputs.insert(wait.to_owned(), answer.clone());
                                completion = Some((answered.clone(), None));
                                break;
                            }
                            if call.operation == crate::protocol::Operation::CancelReviewRequest {
                                check_withdrawal_reply(
                                    &step,
                                    &command.input["request"],
                                    &at,
                                    value,
                                )?;
                            }
                            completion = Some((next.clone(), Some(value.clone())));
                            break;
                        }
                        Reply::DeclaredRefusal { declared_refusal } => {
                            if prior_unknown {
                                report.state = "uncertain".into();
                            } else if let Some(target) = on_declared_refusal {
                                let output =
                                    checked_refusal_output(contract, declared_refusal, &step, &at)?;
                                completion = Some((target.clone(), Some(output)));
                            } else {
                                report.state = "refused".into();
                            }
                            break;
                        }
                        Reply::Uncertain { .. } => {
                            prior_unknown = true;
                            report.state = "uncertain".into();
                        }
                        Reply::ReceiptExpired {
                            receipt_expired: true,
                        } => {
                            report.state = "uncertain".into();
                            // Supported product receipts cannot confirm an
                            // original command after expiry. Neither retry nor
                            // reconciliation may consume a later synthetic reply.
                            if index + 1 < replies.len() {
                                return Err(error(
                                    "scenario.receipt-expired",
                                    format!("/replies/{step}/{}", index + 1),
                                    format!("step {step} replies after receipt-expired, which ends its recovery"),
                                    "Remove the replies after receipt-expired: an expired receipt cannot confirm the original command, so neither retry nor reconciliation consumes another reply.",
                                ));
                            }
                            break;
                        }
                        Reply::ReceiptExpired {
                            receipt_expired: false,
                        } => {
                            return Err(error(
                                "scenario.reply",
                                at,
                                format!("a receipt-expired reply to step {step} is false"),
                                "Write receipt-expired only for a receipt that expired.",
                            ))
                        }
                        Reply::Refused { .. } => {
                            report.state = if prior_unknown {
                                "uncertain"
                            } else {
                                "refused"
                            }
                            .into();
                            break;
                        }
                        Reply::Retryable { retryable } => {
                            // One retryable reply stands for the step's
                            // automatic retries, all failed: an availability
                            // category takes onFailure, as at run time.
                            if let Some(target) = on_failure.as_ref().filter(|_| {
                                !prior_unknown
                                    && crate::worker::availability_failure(retryable).is_some()
                            }) {
                                // A repeated step keeps the rest for its later visits.
                                if index + 1 < replies.len() && !definition.workflow.repeats(&step)
                                {
                                    return Err(error(
                                        "scenario.recovery",
                                        format!("/replies/{step}/{}", index + 1),
                                        format!("step {step} replies after a retryable reply that takes onFailure, so no later reply is consumed"),
                                        "End the replies at the retryable one, as the run leaves the step there.",
                                    ));
                                }
                                completion = Some((target.clone(), None));
                                break;
                            }
                            report.state = if prior_unknown {
                                "uncertain"
                            } else {
                                "retryable"
                            }
                            .into();
                        }
                        Reply::Response { .. } => return Err(replayed()),
                    }
                    // Only retryable and uncertain attempts reach here. After
                    // the last failure, the wait supplies the successful retry
                    // and counts it once, just like a first-attempt success.
                    if index + 1 == replies.len()
                        && matches!(recovery, Some(Recovery::RetrySame))
                        && (!prior_unknown || command.operation.can_retry_after_unknown())
                        && poll_wait(definition, &step)
                            .is_some_and(|wait| scenario.waits.contains_key(wait))
                    {
                        completion = Some((next.clone(), None));
                    }
                }
                if let Some((target, value)) = completion {
                    if let Some(value) = value {
                        if let Some([_, submit, _, _]) = revision_wait {
                            let previous = &outputs[submit]["subject"];
                            let mut next_check = now
                                + chrono::Duration::seconds(i64::from(
                                    crate::runtime::DEFAULT_RESULT_CHECK_SECONDS,
                                ));
                            let pending = if let Some((window, requested, cutoff)) = window {
                                use crate::definition::RevisionObservation;
                                // Synthetic register reads complete at their virtual start time.
                                match window.observe(previous, &value, requested, cutoff, now, now)
                                {
                                    RevisionObservation::Expired => {
                                        step = window.expired.clone();
                                        report.state = "running".into();
                                        continue;
                                    }
                                    RevisionObservation::Pending => {
                                        let floor = now
                                            + chrono::Duration::seconds(i64::from(
                                                crate::store::WAIT_READ_SPACING_SECONDS,
                                            ));
                                        next_check = next_check.min(cutoff).max(floor);
                                        true
                                    }
                                    RevisionObservation::Submitted => false,
                                }
                            } else {
                                previous["version"] == value["data"]["revisionId"]
                            };
                            if pending {
                                // The synthetic BReg clock uses the default poll interval.
                                now = next_check
                                    .min(deadline)
                                    .min(service_limit.unwrap_or(deadline));
                                report.path.pop();
                                continue;
                            }
                        }
                        if !definition.workflow.review_acceptance_matches(
                            &step,
                            &command.input,
                            &value,
                            &outputs,
                            &mut review_ids,
                        ) {
                            return Err(error("scenario.reply",format!("/replies/{step}"),
                                "The acceptance does not identify a fresh review of the requested revision.",
                                "Use the current subject and a fresh requestId for each acceptance."));
                        }
                        outputs.insert(step.clone(), value);
                        definition
                            .workflow
                            .start_visit(&step, &target, &mut outputs);
                    }
                    report.state = "running".into();
                    step = target;
                } else {
                    break;
                }
            }
        }
    }
    report.elapsed_seconds = (now - scenario.admitted_at).num_seconds();
    // A stopped case belongs to the office of the run limit, even while an
    // operator can still recover it. A cancelled case has nothing to recover,
    // and that office still checks what it left behind.
    if matches!(
        report.state.as_str(),
        "deadline-exceeded" | "refused" | "uncertain" | "retryable" | "timed-out" | "cancelled"
    ) {
        report.follow_up = definition
            .workflow
            .deadline_follow_up
            .as_ref()
            .map(|work| work.office.clone());
    }
    if report.state == "deadline-exceeded" {
        let sooner = scenario.expect.path.len() > report.path.len()
            && scenario.expect.path.starts_with(&report.path);
        if cause.is_none() && (sooner || scenario.expect.state != report.state) {
            *cause = Some(error(
                "scenario.expectation",
                stop_pointer(scenario, &report.path),
                "The procedure reached its deadline before this route could finish.",
                "Allow more time for the whole procedure, or shorten the time before this point.",
            ));
        }
    }
    if report.state == "running" {
        return Err(error(
            "scenario.bound",
            "",
            "the run did not finish within the 64-step scenario bound",
            "Keep the fixture within 64 step visits, including repeated reviews.",
        ));
    }
    for (name, wait) in &scenario.waits {
        let made = visits.get(name).map_or(0, |last| last + 1);
        match wait {
            Wait::Observations { .. }
            | Wait::TimedObservations { .. }
            | Wait::CancelAfterPending { .. }
                if made == 0 =>
            {
                let unused = unused_observation(&format!("/waits/{name}/responses"), 0);
                return Ok((report, Some(unused)));
            }
            Wait::RepeatedObservations { visits } if made < visits.len() => {
                let unused = unused_observation(&format!("/waits/{name}/visits/{made}"), 0);
                return Ok((report, Some(unused)));
            }
            _ => {}
        }
    }
    for (kind, requests) in [("reads", reads), ("messages", messages)] {
        if let Some((index, request)) = requests.and_then(|mut list| list.next()) {
            let unused = error(
                "scenario.expectation",
                format!("/expect/{kind}/{index}"),
                format!(
                    "The workflow did not prepare the request at {}.",
                    request.step
                ),
                format!("Check the route and the number of expected {kind}."),
            );
            return Ok((report, Some(unused)));
        }
    }
    Ok((report, None))
}

fn no_replies(step: &str) -> String {
    format!("the run reached call step {step}, which has no synthetic replies")
}

fn unexpected_request(step: &str) -> String {
    format!("The workflow prepared an unexpected request at {step}.")
}

/// Whether this refusal says that a case gives no answer for the step. The
/// planner says that to an owner in other words. The name of the case can stand
/// before the message.
pub(crate) fn unanswered(message: &str, step: &str) -> bool {
    message.ends_with(&no_replies(step)) || message.ends_with(&unexpected_request(step))
}

/// Compare one prepared request with the next one the example lists, if it
/// lists any.
fn expect_request<'a>(
    kind: &str,
    requests: &mut Option<impl Iterator<Item = (usize, &'a ExpectedRequest)>>,
    step: &str,
    connection: &str,
    input: &Value,
) -> Result<()> {
    let Some(requests) = requests else {
        return Ok(());
    };
    let Some((index, request)) = requests.next() else {
        return Err(error(
            "scenario.expectation",
            format!("/expect/{kind}"),
            unexpected_request(step),
            format!("Check the route and the number of expected {kind}."),
        ));
    };
    if request.step.as_str() != step
        || request.connection.as_str() != connection
        || request.input.as_value() != input
    {
        return Err(error(
            "scenario.expectation",
            format!("/expect/{kind}/{index}"),
            format!("The request prepared at {step} differs from the example."),
            "Check the step, connection and complete input for this visit.",
        ));
    }
    Ok(())
}

impl ScenarioReport {
    /// Keep the last day of a calendar limit that starts at `start`.
    fn starts_limit(
        &mut self,
        definition: &Definition,
        step: Option<&str>,
        start: DateTime<Utc>,
    ) -> Result<()> {
        let workflow = &definition.workflow;
        let limit = match step {
            None => Some(workflow.run_limit()?),
            Some(step) => workflow.steps.get(step).and_then(Step::wait_limit),
        };
        let (Some(limit), Some(timezone)) = (limit, &workflow.timezone) else {
            return Ok(());
        };
        let end = limit.end(start, Some(timezone))?;
        if let Some(last_day) = end.last_day {
            self.last_days.push(LastDay {
                step: step.map(str::to_owned),
                last_day,
                ends_at: end
                    .ends_at
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                timezone: timezone.clone(),
            });
        }
        Ok(())
    }

    fn submit_reminder(
        &mut self,
        scenario: &Scenario,
        step: &str,
        visit: usize,
        due: DateTime<Utc>,
    ) -> Result<()> {
        // Suppressed visits consume no Messaging reply. A failure is recorded
        // separately and does not advance the clock or change the review path.
        let attempts = self.call_attempts.entry(step.to_owned()).or_default();
        let replies = scenario.replies.get(step);
        let status = match replies.and_then(|items| items.get(*attempts)) {
            Some(Reply::Success { .. }) => ReminderStatus::Accepted,
            Some(Reply::Refused { .. }) => ReminderStatus::Refused,
            Some(Reply::Retryable { .. }) => ReminderStatus::Retryable,
            Some(
                Reply::Uncertain { .. }
                | Reply::ReceiptExpired {
                    receipt_expired: true,
                },
            ) => ReminderStatus::Uncertain,
            _ => {
                return Err(error(
                    "scenario.reminder-reply",
                    if replies.is_some() {
                        format!("/replies/{step}")
                    } else {
                        "/replies".into()
                    },
                    format!(
                        "The message of wait {step} on visit {} needs a Messaging reply.",
                        visit + 1
                    ),
                    format!("Supply one reply in replies.{step} per submitted message, in order."),
                ))
            }
        };
        *attempts += 1;
        self.frozen_commands += 1;
        self.reminders.push(ReminderReport {
            step: step.to_owned(),
            visit: visit + 1,
            elapsed_seconds: (due - scenario.admitted_at).num_seconds(),
            status,
        });
        Ok(())
    }
}

/// The synthetic reply an interpreted provider response stands for.
fn interpreted_reply(outcome: crate::protocol::CallOutcome) -> Reply {
    use crate::protocol::{CallOutcome, SubmitFailure};
    match outcome {
        CallOutcome::Success(success) => Reply::Success { success },
        CallOutcome::DeclaredRefusal(refusal)
        | CallOutcome::SubmitFailed(SubmitFailure::DeclaredRefusal(refusal)) => {
            Reply::DeclaredRefusal {
                declared_refusal: refusal.refusal_code().to_owned(),
            }
        }
        CallOutcome::Retryable { code, .. }
        | CallOutcome::SubmitFailed(SubmitFailure::Retryable { code, .. }) => {
            Reply::Retryable { retryable: code }
        }
        CallOutcome::Refused { code }
        | CallOutcome::SubmitFailed(SubmitFailure::Refused { code }) => {
            Reply::Refused { refused: code }
        }
        CallOutcome::Uncertain { code } | CallOutcome::UncertainRetryable { code, .. } => {
            Reply::Uncertain { uncertain: code }
        }
        CallOutcome::ReceiptExpired => Reply::ReceiptExpired {
            receipt_expired: true,
        },
        CallOutcome::InForceAmbiguous(_) => Reply::Refused {
            refused: crate::read_in_force::IN_FORCE_AMBIGUOUS.to_owned(),
        },
    }
}

fn report_observations_required(step: &str, pointer: impl Into<String>) -> CoordinatorError {
    error(
        "scenario.wait-observation",
        pointer,
        format!("Wait {step} requires observations from the source."),
        format!("Give the opening response first in waits.{step}.responses. Use type: observations through settlement or expiry, or type: cancel after a pending response."),
    )
}

/// The action that names the wait-for steps a case may state waits for.
fn wait_steps_action(definition: &Definition, lead: &str) -> String {
    let steps = definition
        .workflow
        .steps
        .iter()
        .filter(|(_, step)| matches!(step, Step::WaitFor { .. }))
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>();
    if steps.is_empty() {
        "Remove waits; this workflow declares no wait-for step.".into()
    } else {
        format!("{lead}: {}.", steps.join(", "))
    }
}

/// Match the review client's acceptance checks even if the wait times out.
/// The producer identity used to compute the submission digest belongs to the
/// live connection. Here the digest correlates the receipt with the result.
fn check_review_receipt(step: &str, input: &Value, at: &str, value: &Value) -> Result<()> {
    let invalid_request = |reason: &str| {
        error(
            "scenario.call-input",
            format!("/replies/{step}"),
            format!("The review request from {step} breaks a review rule ({reason})."),
            "Check the request mapping and the example data, including UTF-8 byte limits.",
        )
    };
    let request = ReviewCreateRequest::deserialize(input)
        .map_err(|_| invalid_request("unexpected request format"))?;
    request
        .check()
        .map_err(|rule| invalid_request(&rule.to_string()))?;

    let receipt = ReviewRequestAccepted::deserialize(value).map_err(|_| {
        error(
            "scenario.reply",
            format!("{at}/value"),
            "The reply is not a review acceptance.",
            "Supply a valid request ID, subject, policy and submission digest.",
        )
    })?;
    let (member, repair) = if receipt.request_id.is_nil() {
        ("requestId", "Give the receipt a nonzero request ID.")
    } else if receipt.subject != request.subject {
        (
            "subject",
            "Use the exact submitted subject, version and digest.",
        )
    } else if !request.policy.matches(&receipt.policy) {
        (
            "policy",
            "Use the requested policy, including any pinned version and digest.",
        )
    } else {
        return Ok(());
    };
    Err(error(
        "scenario.reply",
        format!("{at}/value/{member}"),
        format!("The review receipt for {step} has an invalid {member}."),
        repair,
    ))
}

/// As the review client requires: the reply names the request that the step
/// withdraws, `cancelled` holds no other ending, and the result is one that the
/// review protocol accepts.
fn check_withdrawal_reply(step: &str, request: &Value, at: &str, value: &Value) -> Result<()> {
    let accepted = ReviewRequestAccepted::deserialize(request);
    let reply = ReviewCancelResponse::deserialize(value);
    let (Ok(accepted), Ok(reply)) = (accepted, reply) else {
        return Err(error(
            "scenario.reply",
            format!("{at}/value"),
            format!("The reply to {step} cannot be matched to the request that it withdraws."),
            "Supply the outcome and the result of that review request.",
        ));
    };
    let (ReviewCancelResponse::Cancelled { result }
    | ReviewCancelResponse::AlreadyTerminal { result }) = &reply;
    if let Some(member) = differing_member(&accepted, result) {
        return Err(error(
            "scenario.reply",
            format!("{at}/value/result/{member}"),
            format!("The reply to {step} has a different {member} from the request that it withdraws."),
            "Copy requestId, subject, policy and submissionDigest from the request that this step withdraws.",
        ));
    }
    if matches!(reply, ReviewCancelResponse::Cancelled { .. })
        && result.status != ReviewResultStatus::Cancelled
    {
        return Err(error(
            "scenario.reply",
            format!("{at}/value/result/status"),
            format!("The reply to {step} says cancelled, and its result has another status."),
            "Use status cancelled, or outcome already-terminal for a request that ended before.",
        ));
    }
    result.check().map_err(|rule| {
        error(
            "scenario.reply",
            format!("{at}/value/result"),
            format!("The reply to {step} has a result that breaks a review protocol rule: {rule}"),
            "Correct the stated result so the review protocol accepts it.",
        )
    })
}

/// The first member that shows that a result answers another request.
fn differing_member(
    accepted: &ReviewRequestAccepted,
    result: &ReviewResult,
) -> Option<&'static str> {
    [
        ("requestId", result.request_id != accepted.request_id),
        ("subject", result.subject != accepted.subject),
        ("policy", result.policy != accepted.policy),
        (
            "submissionDigest",
            result.submission_digest != accepted.submission_digest,
        ),
    ]
    .into_iter()
    .find_map(|(member, differs)| differs.then_some(member))
}

fn checked_refusal_output(
    contract: &OperationContract,
    code: &str,
    step: &str,
    at: &str,
) -> Result<Value> {
    let invalid = || {
        error(
            "scenario.reply",
            format!("{at}/refusalCode"),
            format!("the declared refusal code for step {step} is outside its contract"),
            "Write a non-empty package-declared refusal code of at most 128 characters without control characters.",
        )
    };
    let refusal = DeclaredRefusal::new(code).ok_or_else(invalid)?;
    let value = serde_json::to_value(refusal).map_err(|_| {
        error(
            "scenario.reply",
            format!("{at}/refusalCode"),
            format!("the declared refusal code for step {step} could not be retained"),
            "Report this Coordinator defect with the project.",
        )
    })?;
    contract.check_refusal(&value).map_err(|_| invalid())?;
    Ok(value)
}

/// An event a case states for step `step`, held to the step's event contract
/// and, for a review result, to the review protocol's rules for a result a
/// producer may return. Refusals name pointers and expectations, never the
/// stated value.
fn check_event(
    definition: &Definition,
    step: &str,
    reference: &CompletionReference,
    value: &Value,
    pointer: String,
) -> Result<()> {
    let completion = definition.completion(reference)?;
    definition.completion_contract(reference)?.check(value).map_err(|violation| {
        contract_error("scenario.wait-event", format!("{pointer}{}", violation.path), &violation,
            &format!("in the completion stated for step {step}; the stated value does not match its typed contract"),
            "Correct the stated value so it satisfies the named completion output.")
    })?;
    if matches!(completion.kind, CompletionKind::CaseworkResult {}) {
        let broken = |rule: String| {
            error("scenario.wait-event", pointer.clone(),
            format!("the review result stated for step {step} breaks a review protocol rule: {rule}"),
            "Correct the stated result so the review protocol accepts it.")
        };
        let result = serde_json::from_value::<ReviewResult>(value.clone())
            .map_err(|_| broken("its members do not form a review result".into()))?;
        result.check().map_err(|rule| broken(rule.to_string()))?;
    }
    if matches!(completion.kind, CompletionKind::PaymentCollection {}) {
        let status =
            serde_json::from_value::<registry_payment_client::CollectionStatus>(value.clone())
                .map_err(|_| {
                    error(
                        "scenario.wait-event",
                        pointer.clone(),
                        format!("the payment status stated for step {step} is malformed"),
                        "Correct the stated payment status so the payment protocol accepts it.",
                    )
                })?;
        status.validate().map_err(|_| {
            error(
                "scenario.wait-event",
                pointer.clone(),
                format!("the payment status stated for step {step} carries inconsistent evidence"),
                "Keep providerReference only on confirmed and failureReason only on failed status.",
            )
        })?;
        if !payment_completion_settles(status.state) {
            return Err(error(
                "scenario.wait-event",
                pointer,
                format!("the payment status stated for step {step} is not terminal"),
                "Use confirmed or failed for an event that settles the wait, or state an explicit timeout.",
            ));
        }
    }
    if matches!(completion.kind, CompletionKind::PaymentDisbursement {}) {
        let parsed =
            serde_json::from_value::<registry_payment_client::DisbursementStatus>(value.clone());
        let status = parsed.map_err(|_| {
            error(
                "scenario.wait-event",
                pointer.clone(),
                format!("the disbursement status stated for step {step} is malformed"),
                "Correct the stated disbursement status so the payment protocol accepts it.",
            )
        })?;
        status.validate().map_err(|_| {
            error(
                "scenario.wait-event",
                pointer.clone(),
                format!(
                    "the disbursement status stated for step {step} carries inconsistent evidence"
                ),
                "Keep providerReference only on provider-confirmed and failureReason only on failed status.",
            )
        })?;
        if !disbursement_completion_settles(status.state) {
            return Err(error(
                "scenario.wait-event",
                pointer,
                format!("the disbursement status stated for step {step} is not terminal"),
                "Use provider-confirmed or failed for an event that settles the wait, or state an explicit timeout.",
            ));
        }
    }
    Ok(())
}

fn payment_completion_settles(state: registry_payment_client::CollectionState) -> bool {
    matches!(
        state,
        registry_payment_client::CollectionState::Confirmed
            | registry_payment_client::CollectionState::Failed
    )
}

fn disbursement_completion_settles(state: registry_payment_client::DisbursementState) -> bool {
    matches!(
        state,
        registry_payment_client::DisbursementState::ProviderConfirmed
            | registry_payment_client::DisbursementState::Failed
    )
}

// The wait in which a run stopped, or was expected to stop, when the case
// supplies it.
fn stop_pointer(scenario: &Scenario, path: &[String]) -> String {
    match path.last() {
        Some(step) if scenario.waits.contains_key(step) => format!("/waits/{step}"),
        _ => "/expect/state".into(),
    }
}

// Only the wait itself knows which of its two routes the recorded time leads
// to. The run continues, and names this cause if its result differs.
fn check_timing(
    scenario: &Scenario,
    path: &[String],
    (taken, other): (Option<&str>, Option<&str>),
    message: &str,
    action: &str,
) -> Option<CoordinatorError> {
    let expected = scenario
        .expect
        .path
        .strip_prefix(path)
        .and_then(|rest| rest.first())
        .map(String::as_str);
    let step = path.last()?;
    if expected.is_none() || expected != other || expected == taken {
        return None;
    }
    Some(error(
        "scenario.expectation",
        format!("/waits/{step}/value/completedAt"),
        message,
        action,
    ))
}

/// A review result belongs to the request accepted at `request`, wherever the
/// case states it.
fn correlate_review(
    definition: &Definition,
    step: &str,
    request: &str,
    value: &Value,
    outputs: &BTreeMap<String, Value>,
    read_at: Option<DateTime<Utc>>,
    path: &str,
) -> Result<()> {
    let accepted = outputs
        .get(request)
        .and_then(|output| serde_json::from_value::<ReviewRequestAccepted>(output.clone()).ok());
    let result = serde_json::from_value::<ReviewResult>(value.clone()).ok();
    let (Some(accepted), Some(result)) = (accepted, result) else {
        return Err(error(
            "scenario.wait-event",
            path,
            format!("The review result for {step} cannot be matched to the request accepted at {request}."),
            format!("Give step {request} a success reply that satisfies the submit-review-request output."),
        ));
    };
    if !definition.workflow.review_follows_submission(
        definition.workflow.answer_step(step),
        value,
        outputs,
    ) {
        return Err(error(
            "scenario.wait-event",
            format!("{path}/completedAt"),
            "The review decision predates the corrected application.",
            "Use a decision completed at or after the register's submission time for this revision.",
        ));
    }
    if read_at.is_some_and(|at| result.available_until <= at) {
        return Err(error(
            "scenario.wait-event",
            format!("{path}/availableUntil"),
            format!("The Casework result for step {step} has expired by the time of the read."),
            "Supply a result retained beyond the read time. An expired result requires attention.",
        ));
    }
    match differing_member(&accepted, &result) {
        Some(member) => Err(error(
            "scenario.wait-event",
            format!("{path}/{member}"),
            format!("The review result for {step} has a different {member} from the one accepted at {request}."),
            format!("Copy requestId, subject, policy and submissionDigest from the success reply to step {request}."),
        )),
        None => Ok(()),
    }
}

/// A stated event belongs to the request its wait names. A review result
/// carries the request identifier, subject, policy and submission digest
/// the request step accepted, as the producer client requires of every
/// result it reads. A refusal names the member that differs, never a value.
fn correlate(
    definition: &Definition,
    step: &str,
    reference: &CompletionReference,
    value: &Value,
    outputs: &BTreeMap<String, Value>,
    read_at: Option<DateTime<Utc>>,
    event_index: Option<usize>,
) -> Result<()> {
    let completion = definition.completion(reference)?;
    let request = &reference.step;
    match &completion.kind {
        CompletionKind::CaseworkResult {} => {
            let path = match event_index {
                Some(index) => format!("/waits/{step}/values/{index}"),
                None => format!("/waits/{step}/value"),
            };
            correlate_review(definition, step, request, value, outputs, read_at, &path)
        }
        CompletionKind::BregProposal {} => {
            let accepted = outputs
                .get(request)
                .and_then(|output| output.get("proposalId"));
            if accepted.is_some() && value.get("proposalId") == accepted {
                return Ok(());
            }
            Err(error(
                "scenario.wait-event",
                format!("/waits/{step}/value/proposalId"),
                format!("the Proposal outcome stated for step {step} names a proposalId other than the one step {request} returned; a follow settles only the Proposal it reads"),
                format!("Copy proposalId from the success reply to step {request}."),
            ))
        }
        CompletionKind::PaymentCollection {} => {
            let accepted = outputs.get(request).and_then(payment_acceptance);
            let observed =
                serde_json::from_value::<registry_payment_client::CollectionStatus>(value.clone())
                    .ok()
                    .map(|status| status.acceptance());
            let (Some(accepted), Some(observed)) = (accepted, observed) else {
                return Err(error(
                    "scenario.wait-event",
                    format!("/waits/{step}/value"),
                    format!("the payment status stated for step {step} cannot be matched to step {request}"),
                    format!("Give step {request} a success reply that satisfies its payment operation output."),
                ));
            };
            if observed == accepted {
                Ok(())
            } else {
                Err(error(
                    "scenario.wait-event",
                    format!("/waits/{step}/value/collectionId"),
                    format!("the payment status stated for step {step} does not retain the exact collection binding step {request} accepted"),
                    format!("Copy collectionId, billId, billVersion, bindingRevision and simulation from step {request}."),
                ))
            }
        }
        CompletionKind::PaymentDisbursement {} => {
            let accepted = outputs.get(request).and_then(disbursement_acceptance);
            let observed = serde_json::from_value::<registry_payment_client::DisbursementStatus>(
                value.clone(),
            )
            .ok()
            .map(|status| registry_payment_client::DisbursementAccepted {
                disbursement_id: status.disbursement_id,
                instruction_record_id: status.instruction_record_id,
                instruction_id: status.instruction_id,
                instruction_version: status.instruction_version,
                binding_revision: status.binding_revision,
                simulation: status.simulation,
            });
            let (Some(accepted), Some(observed)) = (accepted, observed) else {
                return Err(error(
                    "scenario.wait-event",
                    format!("/waits/{step}/value"),
                    format!("the disbursement status stated for step {step} cannot be matched to step {request}"),
                    format!("Give step {request} a success reply that satisfies its payment operation output."),
                ));
            };
            if observed == accepted {
                Ok(())
            } else {
                Err(error(
                    "scenario.wait-event",
                    format!("/waits/{step}/value/disbursementId"),
                    format!("the disbursement status stated for step {step} does not retain the exact instruction binding step {request} accepted"),
                    format!("Copy disbursementId, instructionRecordId, instructionId, instructionVersion, bindingRevision and simulation from step {request}."),
                ))
            }
        }
        CompletionKind::BoundedPoll { .. } => Ok(()),
    }
}

fn payment_acceptance(value: &Value) -> Option<registry_payment_client::CollectionAccepted> {
    serde_json::from_value::<registry_payment_client::CollectionAccepted>(value.clone())
        .ok()
        .or_else(|| {
            serde_json::from_value::<registry_payment_client::CollectionStatus>(value.clone())
                .ok()
                .map(|status| status.acceptance())
        })
}

fn disbursement_acceptance(value: &Value) -> Option<registry_payment_client::DisbursementAccepted> {
    serde_json::from_value::<registry_payment_client::DisbursementAccepted>(value.clone())
        .ok()
        .or_else(|| {
            serde_json::from_value::<registry_payment_client::DisbursementStatus>(value.clone())
                .ok()
                .map(|status| registry_payment_client::DisbursementAccepted {
                    disbursement_id: status.disbursement_id,
                    instruction_record_id: status.instruction_record_id,
                    instruction_id: status.instruction_id,
                    instruction_version: status.instruction_version,
                    binding_revision: status.binding_revision,
                    simulation: status.simulation,
                })
        })
}

/// The differences one case lists before it counts the rest.
const MISMATCHES_LISTED: usize = 20;

const EXPECTATION_ACTION: &str = "Correct this expectation if the run is right; otherwise correct the workflow, Transforms or synthetic replies that produced it.";

/// Each way a finished run differs from its case's expectation, at the
/// expectation it breaks. Steps, run states and outcomes are declared
/// identifiers and accepted values, so a difference in them names both
/// sides. Any other member is named by JSON Pointer and the class of each
/// side, never by value: an expectation may hold values read from a file,
/// and a run may carry them into its result. A case lists its first
/// `MISMATCHES_LISTED` differences and counts the rest.
fn mismatches(scenario: &Scenario, report: &ScenarioReport) -> Vec<CoordinatorError> {
    let expected = &scenario.expect;
    let mut found = Vec::new();
    for index in 0..expected.path.len().max(report.path.len()) {
        let (wanted, reached) = (expected.path.get(index), report.path.get(index));
        if wanted != reached {
            let pointer = format!("/expect/path/{index}");
            // A step only the run took is placed at the path that lacks it.
            let placement = if wanted.is_some() {
                pointer.as_str()
            } else {
                "/expect/path"
            };
            found.push(named(&pointer, placement, "step", wanted, reached));
        }
    }
    if expected.state != report.state {
        found.push(named(
            "/expect/state",
            "/expect/state",
            "state",
            Some(&expected.state),
            Some(&report.state),
        ));
    }
    if !expected.skip_outcome_check && expected.outcome != report.outcome {
        // An expected absence is authored at the outcome itself.
        let pointer = if expected.outcome.is_some() {
            "/expect/outcome/value"
        } else {
            "/expect/outcome"
        };
        found.push(named(
            pointer,
            pointer,
            "outcome",
            expected.outcome.as_ref(),
            report.outcome.as_ref(),
        ));
    }
    if let Some(reminders) = &expected.reminders {
        differences(
            Some(&json!(reminders)),
            Some(&json!(report.reminders)),
            "/expect/reminders".into(),
            &mut found,
        );
    }
    if (expected.follow_up.is_some() || expected.follow_up_absent)
        && expected.follow_up != report.follow_up
    {
        let pointer = if expected.follow_up_absent {
            "/expect/followUpAbsent"
        } else {
            "/expect/followUp"
        };
        found.push(named(
            pointer,
            pointer,
            "follow-up office",
            expected.follow_up.as_ref(),
            report.follow_up.as_ref(),
        ));
    }
    if let Some(output) = &expected.output {
        differences(
            Some(output),
            report.output.as_ref(),
            "/expect/output".into(),
            &mut found,
        );
    }
    if let Some(seconds) = expected.elapsed_seconds {
        differences(
            Some(&Value::from(seconds)),
            Some(&Value::from(report.elapsed_seconds)),
            "/expect/workflowElapsedSeconds".into(),
            &mut found,
        );
    }
    if found.len() > MISMATCHES_LISTED {
        let more = found.len() - MISMATCHES_LISTED;
        found.truncate(MISMATCHES_LISTED);
        let noun = if more == 1 {
            "difference"
        } else {
            "differences"
        };
        found.push(error(
            "scenario.expectation",
            "/expect",
            format!("and {more} more {noun}"),
            EXPECTATION_ACTION,
        ));
    }
    found
}

/// A step, run state or outcome that differs, named on each side.
fn named(
    pointer: &str,
    placement: &str,
    kind: &str,
    expected: Option<&String>,
    observed: Option<&String>,
) -> CoordinatorError {
    let side = |value: Option<&String>| {
        value.map_or_else(|| format!("no {kind}"), |value| format!("{kind} {value}"))
    };
    error(
        "scenario.expectation",
        placement,
        format!(
            "{pointer}: expected {}, observed {}",
            side(expected),
            side(observed)
        ),
        EXPECTATION_ACTION,
    )
}

/// Every member at or below `pointer` where `observed` differs from
/// `expected`. Objects are compared member by member and arrays item by item;
/// any other pair differs as a whole.
fn differences(
    expected: Option<&Value>,
    observed: Option<&Value>,
    pointer: String,
    found: &mut Vec<CoordinatorError>,
) {
    match (expected, observed) {
        (Some(Value::Object(expected)), Some(Value::Object(observed))) => {
            let members = expected
                .keys()
                .chain(observed.keys())
                .collect::<BTreeSet<_>>();
            for member in members {
                let escaped = member.replace('~', "~0").replace('/', "~1");
                differences(
                    expected.get(member),
                    observed.get(member),
                    format!("{pointer}/{escaped}"),
                    found,
                );
            }
        }
        (Some(Value::Array(expected)), Some(Value::Array(observed))) => {
            for index in 0..expected.len().max(observed.len()) {
                differences(
                    expected.get(index),
                    observed.get(index),
                    format!("{pointer}/{index}"),
                    found,
                );
            }
        }
        (expected, observed) if expected != observed => {
            // A member only the run has is placed at the expectation that
            // lacks it.
            let placement = match expected {
                Some(_) => pointer.as_str(),
                None => pointer.rsplit_once('/').map_or("", |(parent, _)| parent),
            };
            found.push(difference(&pointer, placement, expected, observed));
        }
        _ => {}
    }
}

/// One member that differs, named by its pointer and the class of each side.
fn difference(
    pointer: &str,
    placement: &str,
    expected: Option<&Value>,
    observed: Option<&Value>,
) -> CoordinatorError {
    let classed = |side: Option<&Value>| {
        side.map_or_else(
            || "absent".to_owned(),
            |value| format!("class {}", class(value)),
        )
    };
    let cause = match (expected, observed) {
        (Some(_), None) => "the run has no value here",
        (None, _) => "the expectation has no value here",
        (Some(expected), Some(observed)) if class(expected) == class(observed) => {
            "the values differ"
        }
        _ => "the classes differ",
    };
    error(
        "scenario.expectation",
        placement,
        format!(
            "{pointer}: {cause} (expected {}, observed {})",
            classed(expected),
            classed(observed)
        ),
        EXPECTATION_ACTION,
    )
}

pub fn check(definition: &Definition, document: &ScenarioDocument) -> Result<Vec<ScenarioReport>> {
    document
        .cases
        .iter()
        .map(|scenario| {
            run(definition, scenario).map_err(|error| {
                if error.file.as_deref().map(std::path::PathBuf::as_path)
                    == Some(Path::new(SCENARIOS_FILE))
                {
                    let pointer = case_pointer(&error);
                    error.at(SCENARIOS_FILE, pointer)
                } else {
                    error
                }
            })
        })
        .collect()
}

/// Every fixture of one project, as `check` and `test` both report them. Each
/// refusal is placed where it was authored: in the workflow when a step
/// refused the value it computed, otherwise in the fixture file. One workflow
/// refusal that several fixtures reach is reported once and names each of them.
pub(crate) fn run_fixtures(
    definition: &Definition,
    workflow: &Document,
    fixtures: &[LoadedFixture],
) -> (Vec<Value>, Vec<Diagnostic>) {
    let mut found: Vec<(Diagnostic, Vec<&str>)> = Vec::new();
    let mut cases = Vec::new();
    for fixture in fixtures {
        let scenario = &fixture.scenario;
        let document = &fixture.document;
        let unknown = unknown_references(definition, document, scenario);
        let (mut value, findings) = if !unknown.is_empty() {
            (json!({"name": scenario.name}), unknown)
        } else {
            match compare(definition, scenario) {
                Ok((report, differences)) => {
                    let findings = differences
                        .into_iter()
                        .flat_map(|mismatch| placed(mismatch, workflow, document))
                        .collect();
                    // A fixture reports its name, its verdict and the declared
                    // steps, state, outcome and effect metadata. Message inputs,
                    // receipts and the values it computed stay out of the report.
                    let mut case = json!({
                        "name": scenario.name,
                        "path": report.path,
                        "state": report.state,
                        "outcome": report.outcome,
                    });
                    if let Some(source) = &scenario.source {
                        case["sourceTrigger"] = json!(source.trigger.as_str());
                    }
                    if !report.reminders.is_empty() {
                        case["reminders"] = json!(report.reminders);
                    }
                    if let Some(office) = report.follow_up {
                        case["followUp"] = json!(office);
                    }
                    // Only the times of the fixture and the declared limits
                    // decide these dates.
                    if !report.last_days.is_empty() {
                        case["lastDays"] = json!(report.last_days);
                    }
                    // Names from the synthetic replies of the fixture itself.
                    if !report.left_out.is_empty() {
                        case["leftOut"] = json!(report.left_out);
                    }
                    (case, findings)
                }
                Err(refused) => (
                    json!({"name": scenario.name}),
                    placed(in_owner_words(refused, workflow), workflow, document),
                ),
            }
        };
        value["status"] = json!(if findings.is_empty() {
            "passed"
        } else {
            "failed"
        });
        for finding in findings {
            match found.iter_mut().find(|(seen, _)| *seen == finding) {
                Some((_, names)) => names.push(&scenario.name),
                None => found.push((finding, vec![&scenario.name])),
            }
        }
        cases.push(value);
    }
    let diagnostics = found
        .into_iter()
        .map(|(mut finding, names)| {
            let cases = if names.len() == 1 { "case" } else { "cases" };
            finding.message = format!("scenario {cases} {}: {}", names.join(", "), finding.message);
            finding
        })
        .collect();
    (cases, diagnostics)
}

/// Steps and outcomes a fixture names that the workflow does not declare.
/// Running such a fixture would only report them again as a later refusal.
fn unknown_references(
    definition: &Definition,
    document: &Document,
    scenario: &Scenario,
) -> Vec<Diagnostic> {
    let workflow = &definition.workflow;
    let declared = |names: Vec<&str>| names.join(", ");
    let steps = || declared(workflow.steps.keys().map(String::as_str).collect());
    let calls = || {
        declared(
            workflow
                .steps
                .iter()
                .filter(|(_, step)| matches!(step, Step::Call { .. }))
                .map(|(name, _)| name.as_str())
                .collect(),
        )
    };
    let mut findings = Vec::new();
    let mut unknown = |pointer: String, message: String, action: String| {
        findings.push(document.diagnostic_at_value(
            Severity::Error,
            "coordinator.scenarios.unknown-reference",
            &pointer,
            &message,
            &action,
        ));
    };
    for (member, step) in scenario
        .replies
        .keys()
        .map(|step| ("replies", step))
        .chain(scenario.recovery.keys().map(|step| ("recovery", step)))
    {
        if !workflow.steps.contains_key(step) {
            unknown(
                format!("/{member}/{step}"),
                format!("{member} names step {step}, which this workflow does not declare"),
                format!("Name one of the call steps: {}.", calls()),
            );
        }
    }
    for step in scenario.waits.keys() {
        if !workflow.steps.contains_key(step) {
            unknown(
                format!("/waits/{step}"),
                format!("waits name step {step}, which this workflow does not declare"),
                wait_steps_action(definition, "Name one of the wait-for steps"),
            );
        }
    }
    for (position, reminder) in scenario.expect.reminders.iter().flatten().enumerate() {
        if !workflow.reminders.contains_key(reminder.step.as_str()) {
            unknown(
                format!("/expect/reminders/{position}/step"),
                format!(
                    "The expected reminder names step {}, which has no reminder.",
                    reminder.step
                ),
                "Name a wait with a conditional reminder or remove this expected submission."
                    .into(),
            );
        }
    }
    for (position, step) in scenario.expect.path.iter().enumerate() {
        if !workflow.steps.contains_key(step) {
            unknown(
                format!("/expect/path/{position}"),
                format!(
                    "the expected path names step {step}, which this workflow does not declare"
                ),
                format!("Name one of the declared steps: {}.", steps()),
            );
        }
    }
    if let Some(outcome) = scenario
        .expect
        .outcome
        .as_ref()
        .filter(|outcome| !workflow.outcomes.contains_key(*outcome))
    {
        unknown(
            "/expect/outcome/value".into(),
            format!("the expected outcome {outcome} is not declared by this workflow"),
            format!(
                "Name one of the declared outcomes: {}.",
                declared(workflow.outcomes.keys().map(String::as_str).collect())
            ),
        );
    }
    findings
}

/// Name both questions and the office of a question that an example asks again.
/// Only a workflow that `author` wrote says which office a step asks. It has the
/// label of an office only when that office also gets follow-up work.
fn in_owner_words(mut refused: CoordinatorError, workflow: &Document) -> CoordinatorError {
    let Some(RefusalDetail::AskedAgain { step, first }) = refused.refusal_detail.as_deref() else {
        return refused;
    };
    let text = |pointer: String| match &workflow.root().pointer(&pointer)?.value {
        NodeValue::String(text) => Some(text.text.as_str()),
        _ => None,
    };
    let named = |kind: &str, id: &str| match text(format!("/workflow/{kind}/{id}/label")) {
        Some(label) => format!("{id} ({label})"),
        None => id.to_owned(),
    };
    let message = text(format!("/authoring/placements/{step}/office")).map(|office| {
        format!(
            "{} asks the office {} about the same version as {}, under the same policy. Casework would return that request, also when it was withdrawn, and nobody would be asked.",
            named("activities", step),
            named("workLists", office),
            named("activities", first),
        )
    });
    let action = format!("Choose another office for {step}, or a reading of a newer version. To wait longer, raise waitSeconds (the time limit) of {first} instead.");
    if let Some(message) = message {
        refused.message = message;
        refused = refused.suggest(action);
    }
    refused
}

/// The findings of one refusal from a fixture, placed in the workflow when a
/// step refused what it computed, and otherwise in the fixture document.
fn placed(refused: CoordinatorError, workflow: &Document, document: &Document) -> Vec<Diagnostic> {
    if refused.file.as_deref().map(std::path::PathBuf::as_path) == Some(Path::new("workflow.yaml"))
    {
        return authoring::positioned(workflow, refused)
            .report()
            .into_diagnostics();
    }
    if !refused.diagnostics.is_empty() {
        return refused.diagnostics.into_vec();
    }
    let pointer = case_pointer(&refused);
    refused
        .report()
        .into_diagnostics()
        .into_iter()
        .map(|finding| {
            document.diagnostic_at_value(
                finding.severity,
                &finding.code,
                &pointer,
                &finding.message,
                &finding.suggested_action,
            )
        })
        .collect()
}

/// Where a refusal from `run` sits in its fixture document: at the pointer a
/// refusal carries relative to that fixture, or at the fixture root.
pub(crate) fn case_pointer(error: &CoordinatorError) -> String {
    error
        .field
        .as_deref()
        .filter(|field| {
            field.starts_with('/')
                && error.file.as_deref().map(std::path::PathBuf::as_path)
                    == Some(Path::new(SCENARIOS_FILE))
        })
        .unwrap_or_default()
        .to_owned()
}

/// The status of a synthetic command response the worker would never hand to
/// the interpretation Transform, with the reply that models what the worker
/// does instead. The worker reads the status before any body, so a scenario
/// cannot show the Transform reading a redirect, a 429 or a server failure.
fn uninterpreted_status(response: &Value) -> Option<(String, &'static str)> {
    use crate::external_http::{command_status, CommandStatus};
    let Some(status) = response
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|status| u16::try_from(status).ok())
        .and_then(|status| reqwest::StatusCode::from_u16(status).ok())
    else {
        return Some((
            "outside 100 to 999".into(),
            "Give the response an HTTP status from 100 to 999, as a provider answer carries.",
        ));
    };
    let action = match command_status(status) {
        CommandStatus::Interpreted => return None,
        CommandStatus::Redirect => {
            "Reply with type: uncertain and code: external-redirect; the worker never follows a redirect and holds the command as uncertain."
        }
        CommandStatus::RateLimited => {
            "Reply with type: retryable and code: external-rate-limited; the worker retries a 429 as a command the provider did not process."
        }
        CommandStatus::Unavailable => {
            "Reply with type: uncertain and code: external-unavailable; the worker retries a 503 under the same command and holds it as uncertain until a later answer settles it."
        }
        CommandStatus::Gateway => {
            "Reply with type: uncertain and code: transport-uncertain; the worker holds a gateway failure as uncertain for same-command recovery."
        }
        CommandStatus::ServerFailure => {
            "Reply with type: uncertain and code: external-uncertain; the worker holds a server failure as uncertain for same-command recovery."
        }
    };
    Some((status.as_u16().to_string(), action))
}

/// A value outside an operation contract. The message names where the value
/// leaves the contract and what the contract expects, never the value.
fn contract_error(
    code: &'static str,
    within: String,
    violation: &Violation,
    context: &str,
    action: &str,
) -> CoordinatorError {
    let at = if violation.path.is_empty() {
        String::new()
    } else {
        format!(" at {}", violation.path)
    };
    CoordinatorError::new(
        code,
        format!("expected {}{at} {context}", violation.expected),
    )
    .at(SCENARIOS_FILE, within)
    .suggest(action)
}

/// A refusal at `pointer` within the case that reached it.
fn error(
    code: &'static str,
    pointer: impl Into<String>,
    message: impl Into<String>,
    action: impl Into<String>,
) -> CoordinatorError {
    CoordinatorError::new(code, message)
        .at(SCENARIOS_FILE, pointer)
        .suggest(action)
}

#[cfg(test)]
mod payment_tests {
    use super::*;
    use registry_payment_client::CollectionState;

    #[test]
    fn only_terminal_payment_states_settle_a_scenario_wait() {
        for state in [
            CollectionState::Accepted,
            CollectionState::Pending,
            CollectionState::Unknown,
        ] {
            assert!(!payment_completion_settles(state));
        }
        for state in [CollectionState::Confirmed, CollectionState::Failed] {
            assert!(payment_completion_settles(state));
        }
    }

    #[test]
    fn only_terminal_disbursement_states_settle_a_scenario_wait() {
        use registry_payment_client::DisbursementState;

        for state in [
            DisbursementState::Accepted,
            DisbursementState::Pending,
            DisbursementState::Unknown,
        ] {
            assert!(!disbursement_completion_settles(state));
        }
        for state in [
            DisbursementState::ProviderConfirmed,
            DisbursementState::Failed,
        ] {
            assert!(disbursement_completion_settles(state));
        }
    }
}
