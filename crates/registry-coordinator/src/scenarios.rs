// SPDX-License-Identifier: Apache-2.0
//! Bounded offline scenarios over the exact workflow graph and pure mappings.

use crate::{
    authoring,
    contracts::Violation,
    definition::{class, parse_timestamp, CompletionKind, CompletionReference, Definition, Step},
    protocol::{CallRequest, DeclaredRefusal},
    CoordinatorError, Result,
};
use chrono::{DateTime, Utc};
use registry_platform_config::AuthoredExpressions;
use registry_platform_yaml::{
    lookalike_local_id_pairs, ApiVersion, BoundedU32, Diagnostic, Document, EnvelopeRule, Expect,
    ForeignValue, FormatSpec, Invalid, LocalId, Reader, RetiredApiVersion, Severity, Source,
    UniqueList,
};
use registry_review_protocol::{ReviewRequestAccepted, ReviewResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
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
const MAX_REPLIES_PER_STEP: usize = 8;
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

// The authored format is separate from the stable offline execution types.
/// One offline fixture for a workflow: runs the workflow from a start input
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
    /// The start input, which must satisfy the workflow input schema.
    input: ForeignValue,
    /// The synthetic replies each call step receives, by step, in the order
    /// its attempts consume them: 1 to 8 per step. A reply after the first
    /// needs a recovery for that step.
    #[cfg_attr(feature = "schema", schemars(schema_with = "replies_schema"))]
    replies: BTreeMap<LocalId, Vec<AuthoredReply>>,
    /// The operator recovery each call step receives after a retryable or
    /// uncertain reply, by step, so the step consumes its next reply.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "recovery_schema"))]
    recovery: BTreeMap<LocalId, Recovery>,
    /// What each wait-for step the run reaches receives, by step: the event
    /// it waits for, or its timeout.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "waits_schema"))]
    waits: BTreeMap<LocalId, AuthoredWait>,
    /// Where the run must stop.
    expect: AuthoredExpectation,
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
    /// The event arrives when the wait starts; the run continues at the
    /// step's `next` with `value` as the step's output.
    Event {
        /// The event, which must satisfy the step's event contract. A review
        /// result must also be one the review protocol accepts, for the
        /// request identifier, subject, policy and submission digest the
        /// request step accepted.
        value: ForeignValue,
    },
    /// The host repeats the accepted external read and interprets these
    /// synthetic typed responses under the completion's named Transform.
    Observations {
        /// One to 128 bounded response objects in observation order.
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
        responses: Vec<ForeignValue>,
    },
    /// No event arrives: the clock moves by the step's `timeoutSeconds`, and
    /// the run continues at its `onTimeout`, or stops as `timed-out` when the
    /// step has none. An earlier service deadline takes `onDeadline`. The
    /// hard run deadline stops the run as `deadline-exceeded`.
    Timeout {},
    /// An authorized caller cancels the run while this wait is durably
    /// parked. The run continues at `onCancel`, or stops as `cancelled` when
    /// the step has none.
    Cancel {},
}
registry_platform_yaml::tagged_union!(AuthoredWait);

/// Where the run must stop. Omitted members are not checked.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct AuthoredExpectation {
    /// The steps the run reaches, in order.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 64)))]
    path: UniqueList<LocalId>,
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
    workflow_elapsed_seconds: Option<BoundedU32<0, 31_536_000>>,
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    pub admitted_at: DateTime<Utc>,
    pub input: Value,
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
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Recovery {
    RetrySame,
    Reconcile,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Reply {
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

/// What a wait-for step receives: the event it waits for, or its timeout.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Wait {
    Event { value: Value },
    Observations { responses: Vec<Value> },
    Timeout,
    Cancel,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Expectation {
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

impl CoordinatorFixture {
    fn into_scenario(self, document: &Document) -> Result<Scenario> {
        let mut findings = Vec::new();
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
        for (step, replies) in &self.replies {
            bound(
                &format!("/replies/{step}"),
                (1..=MAX_REPLIES_PER_STEP).contains(&replies.len()),
                &format!("expected from 1 to {MAX_REPLIES_PER_STEP} synthetic replies"),
            );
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
            input: self.input.into_value(),
            replies: self
                .replies
                .into_iter()
                .map(|(step, replies)| {
                    (
                        step.into_string(),
                        replies
                            .into_iter()
                            .map(|reply| match reply {
                                AuthoredReply::Success { value } => Reply::Success {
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
                            AuthoredWait::Event { value } => Wait::Event {
                                value: value.into_value(),
                            },
                            AuthoredWait::Observations { responses } => Wait::Observations {
                                responses: responses
                                    .into_iter()
                                    .map(ForeignValue::into_value)
                                    .collect(),
                            },
                            AuthoredWait::Timeout {} => Wait::Timeout,
                            AuthoredWait::Cancel {} => Wait::Cancel,
                        },
                    )
                })
                .collect(),
            expect: Expectation {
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
            },
        })
    }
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
    crate::schema::finish(&mut schema, API_VERSION, KIND, SCHEMA_ID);
    Ok(format!("{}\n", serde_json::to_string_pretty(&schema)?))
}

/// This runner never resolves runtime configuration or opens network/database I/O.
/// Responses, outages and recovery are synthetic scenario replies, not Dispatch
/// or downstream product proofs. Time advances to authored wait instants and
/// stated timeouts, bounded by the workflow deadline.
pub fn run(definition: &Definition, scenario: &Scenario) -> Result<ScenarioReport> {
    let report = execute(definition, scenario)?;
    match mismatches(scenario, &report).into_iter().next() {
        Some(mismatch) => Err(mismatch),
        None => Ok(report),
    }
}

/// One case run to its end, before the run is compared with its expectation.
fn execute(definition: &Definition, scenario: &Scenario) -> Result<ScenarioReport> {
    definition
        .validate_input(&scenario.input)
        .map_err(|refused| match definition.input_refusal(&scenario.input) {
            Some(detail) => CoordinatorError {
                message: format!("the workflow input schema refuses the case input{detail}"),
                ..refused
            }
            .at(SCENARIOS_FILE, "/input")
            .suggest("Correct the case input, or the workflow input schema if the input is right."),
            None => refused,
        })?;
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
        let Some(Step::Call { call, .. }) = definition.workflow.steps.get(step) else {
            return Err(error(
                "scenario.reply-step",
                format!("/replies/{step}"),
                format!("replies name step {step}, which is not a call step"),
                format!("Give replies only to call steps: {}.", call_steps()),
            ));
        };
        // Every synthetic success is held to the operation output, whether or
        // not this run consumes it.
        let operation = call.operation.as_str();
        for (index, reply) in replies.iter().enumerate() {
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
                Reply::Success { success } => {
                    definition.operation_contract(call)?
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
                    if definition.workflow.operation(call).refusal.is_none() {
                        return Err(error(
                            "scenario.reply",
                            format!("/replies/{step}/{index}"),
                            format!("step {step} calls {operation}, which cannot return a package-declared business refusal"),
                            "Use declared-refusal only for an operation that declares business refusals; use refused for an operational or authority refusal.",
                        ));
                    }
                    if !declared_refusal_valid(definition, call, declared_refusal)? {
                        return Err(error(
                            "scenario.reply",
                            format!("/replies/{step}/{index}/refusalCode"),
                            format!("the declared refusal code for step {step} is outside its contract"),
                            "Write a non-empty package-declared refusal code of at most 128 characters without control characters.",
                        ));
                    }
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
                    definition.operation_contract(call)?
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
        // Every stated event is held to its contract, whether or not this
        // run reaches the wait.
        if let Wait::Event { value } = wait {
            check_event(definition, step, wait_for, value)?;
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
    let mut commands: BTreeMap<String, CallRequest> = BTreeMap::new();
    let mut report = ScenarioReport {
        name: scenario.name.clone(),
        path: Vec::new(),
        state: "running".into(),
        outcome: None,
        output: None,
        elapsed_seconds: 0,
        call_attempts: BTreeMap::new(),
        frozen_commands: 0,
    };
    for _ in 0..=64 {
        if now >= deadline {
            report.state = "deadline-exceeded".into();
            break;
        }
        report.path.push(step.clone());
        match definition.workflow.steps.get(&step).ok_or_else(|| {
            error(
                "scenario.step",
                "",
                format!("the run reached step {step}, which the workflow does not declare"),
                "Run check on the project; a checked workflow names only declared steps.",
            )
        })? {
            Step::WaitUntil { next, .. } => {
                let authored = parse_timestamp(&definition.evaluate_synthetic(
                    &step,
                    &scenario.input,
                    &outputs,
                )?)?;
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
                timeout_seconds,
                next,
                on_timeout,
                on_cancel,
            } => {
                let step_timeout = now + chrono::Duration::seconds(i64::from(*timeout_seconds));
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
                    error(
                        "scenario.wait",
                        at,
                        format!("the run reached wait step {step}, which this case states no event or timeout for"),
                        format!("Add waits.{step} with the event this wait receives ({{type: event, value: ...}}) or {{type: timeout}}."),
                    )
                })?;
                match wait {
                    Wait::Event { value } => {
                        correlate(definition, &step, wait_for, value, &outputs)?;
                        outputs.insert(step.clone(), value.clone());
                        step = next.clone();
                    }
                    Wait::Observations { responses } => {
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
                                format!("/waits/{step}/responses"),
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
                        for (index, response) in responses.iter().enumerate() {
                            if now > timeout_at
                                || (now == timeout_at && service_timeout.is_none())
                                || now >= deadline
                            {
                                break;
                            }
                            contract.check_output(response).map_err(|violation| contract_error("scenario.wait-observation", format!("/waits/{step}/responses/{index}{}", violation.path), &violation,
                                "in the synthetic polling response; it does not match the resolved Operation output", "Correct this response to satisfy the resolved Operation output schema."))?;
                            match crate::completion::interpret_poll(definition, command, wait_for, response.clone(), true) {
                                crate::protocol::CompletionObservation::Settled(value) => { terminal = Some(value); break; },
                                crate::protocol::CompletionObservation::Pending { .. } => { now += chrono::Duration::seconds(i64::from(*interval_seconds)); },
                                _ => return Err(error("scenario.wait-observation", format!("/waits/{step}/responses/{index}"), "the pinned polling interpretation did not establish a valid observation", "Correct the interpretation Transform and response correlation under the named completion contract.")),
                            }
                        }
                        if let Some(value) = terminal {
                            check_event(definition, &step, wait_for, &value)?;
                            outputs.insert(step.clone(), value);
                            step = next.clone();
                        } else if now >= timeout_at {
                            now = timeout_at.min(deadline);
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
                        } else if now >= deadline {
                            report.state = "deadline-exceeded".into();
                            break;
                        } else {
                            return Err(error("scenario.wait-observation", format!("/waits/{step}/responses"), "the observations end while the completion is pending", "Add the remaining observations through a terminal result, or state an explicit timeout."));
                        }
                    }
                    Wait::Timeout => {
                        now = timeout_at.min(deadline);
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
                    Wait::Cancel => match on_cancel {
                        // The operator's cancel wins over the service
                        // deadline, as at run time.
                        Some(route) => {
                            service_deadline = None;
                            step = route.clone();
                        }
                        None => {
                            report.state = "cancelled".into();
                            break;
                        }
                    },
                }
            }
            Step::Choose { cases, .. } => {
                let choice = definition.evaluate_synthetic(&step, &scenario.input, &outputs)?;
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
            Step::Finish { finish, output } => {
                let result = match output {
                    Some(_) => definition.evaluate_synthetic(&step, &scenario.input, &outputs)?,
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
                break;
            }
            Step::Call {
                call,
                next,
                on_failure,
                on_declared_refusal,
                ..
            } => {
                let value = definition.evaluate_synthetic(&step, &scenario.input, &outputs)?;
                let operation = call.operation.as_str();
                definition.operation_contract(call)?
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
                let command = CallRequest {
                    connection: call.connection.clone(),
                    operation: call.operation,
                    operation_contract: definition.workflow.operation(call).action.clone(),
                    input: value,
                    idempotency_key: if call.operation.requires_key() {
                        Some(format!(
                            "scenario-{}",
                            registry_platform_config::sha256_uri(
                                format!("{}\0{}\0{}", scenario.name, step, definition.digest)
                                    .as_bytes()
                            )
                        ))
                    } else {
                        None
                    },
                };
                commands.insert(step.clone(), command.clone());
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
                        format!("the run reached call step {step}, which has no synthetic replies"),
                        format!(
                            "Add replies.{step} with the replies this call receives in this case."
                        ),
                    )
                })?;
                let recovery = scenario.recovery.get(&step);
                let mut prior_unknown = false;
                let mut completion = None;
                for (index, reply) in replies.iter().enumerate() {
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
                    if index > 0 && recovery.is_none() {
                        return Err(error(
                            "scenario.recovery",
                            at,
                            format!("step {step} has a reply after its first, and no recovery to consume it"),
                            format!("Add recovery.{step} (retry-same or reconcile), or keep only the first reply."),
                        ));
                    }
                    if index > 0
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
                    if index > 0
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
                        Reply::Success { success: value } => {
                            completion = Some((next.clone(), Some(value.clone())));
                            break;
                        }
                        Reply::DeclaredRefusal { declared_refusal } => {
                            if prior_unknown {
                                report.state = "uncertain".into();
                            } else if let Some(target) = on_declared_refusal {
                                let refusal = DeclaredRefusal::new(declared_refusal).ok_or_else(|| {
                                    error(
                                        "scenario.reply",
                                        format!("{at}/refusalCode"),
                                        format!("the declared refusal code for step {step} is outside its contract"),
                                        "Write a non-empty package-declared refusal code of at most 128 characters without control characters.",
                                    )
                                })?;
                                let output = serde_json::to_value(refusal).map_err(|_| {
                                    error(
                                        "scenario.reply",
                                        format!("{at}/refusalCode"),
                                        format!("the declared refusal code for step {step} could not be retained"),
                                        "Report this Coordinator defect with the project.",
                                    )
                                })?;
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
                                if index + 1 < replies.len() {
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
                }
                if let Some((target, value)) = completion {
                    if let Some(value) = value {
                        outputs.insert(step.clone(), value);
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
    if report.state == "running" {
        return Err(error(
            "scenario.bound",
            "",
            "the run did not finish within the 64-step scenario bound",
            "Run check on the project; a checked workflow finishes within its steps.",
        ));
    }
    Ok(report)
}

/// The synthetic reply an interpreted provider response stands for.
fn interpreted_reply(outcome: crate::protocol::CallOutcome) -> Reply {
    use crate::protocol::CallOutcome;
    match outcome {
        CallOutcome::Success(success) => Reply::Success { success },
        CallOutcome::DeclaredRefusal(refusal) => Reply::DeclaredRefusal {
            declared_refusal: refusal.refusal_code().to_owned(),
        },
        CallOutcome::Retryable { code, .. } => Reply::Retryable { retryable: code },
        CallOutcome::Refused { code } => Reply::Refused { refused: code },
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

/// An event a case states for step `step`, held to the step's event contract
/// and, for a review result, to the review protocol's rules for a result a
/// producer may return. Refusals name pointers and expectations, never the
/// stated value.
fn declared_refusal_valid(
    definition: &Definition,
    call: &crate::definition::Call,
    code: &str,
) -> Result<bool> {
    let Some(schema) = &definition.workflow.operation(call).refusal else {
        return Ok(false);
    };
    let Some(refusal) = DeclaredRefusal::new(code) else {
        return Ok(false);
    };
    let value = serde_json::to_value(refusal).map_err(|_| {
        CoordinatorError::new(
            "scenario.reply",
            "the declared refusal could not be encoded",
        )
    })?;
    Ok(crate::definition::compile_schema(schema)?.is_valid(&value))
}

fn check_event(
    definition: &Definition,
    step: &str,
    reference: &CompletionReference,
    value: &Value,
) -> Result<()> {
    let pointer = format!("/waits/{step}/value");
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
) -> Result<()> {
    let completion = definition.completion(reference)?;
    let request = &reference.step;
    match &completion.kind {
        CompletionKind::CaseworkResult {} => {
            let accepted = outputs.get(request).and_then(|output| {
                serde_json::from_value::<ReviewRequestAccepted>(output.clone()).ok()
            });
            let result = serde_json::from_value::<ReviewResult>(value.clone()).ok();
            let (Some(accepted), Some(result)) = (accepted, result) else {
                return Err(error(
                    "scenario.wait-event",
                    format!("/waits/{step}/value"),
                    format!("the review result stated for step {step} cannot be matched to the request step {request} accepted"),
                    format!("Give step {request} a success reply that satisfies the submit-review-request output."),
                ));
            };
            let differs = [
                ("requestId", result.request_id != accepted.request_id),
                ("subject", result.subject != accepted.subject),
                ("policy", result.policy != accepted.policy),
                (
                    "submissionDigest",
                    result.submission_digest != accepted.submission_digest,
                ),
            ]
            .into_iter()
            .find_map(|(member, differs)| differs.then_some(member));
            match differs {
                Some(member) => Err(error(
                    "scenario.wait-event",
                    format!("/waits/{step}/value/{member}"),
                    format!("the review result stated for step {step} carries a {member} other than the one step {request} accepted; the producer client refuses a result for another request"),
                    format!("Copy requestId, subject, policy and submissionDigest from the success reply to step {request}."),
                )),
                None => Ok(()),
            }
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
            match execute(definition, scenario) {
                Ok(report) => {
                    let findings = mismatches(scenario, &report)
                        .into_iter()
                        .flat_map(|mismatch| placed(mismatch, workflow, document))
                        .collect();
                    // A fixture reports its name, its verdict and the declared
                    // steps, state and outcome its run reached; the values
                    // its run computed stay out of the report.
                    (
                        json!({
                            "name": scenario.name,
                            "path": report.path,
                            "state": report.state,
                            "outcome": report.outcome,
                        }),
                        findings,
                    )
                }
                Err(refused) => (
                    json!({"name": scenario.name}),
                    placed(refused, workflow, document),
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
