// SPDX-License-Identifier: Apache-2.0
//! Strict project journeys and candidate-bound, non-authorizing test receipts.
//!
//! Journey source is reviewed project input, not HTTP authority. The validator
//! therefore resolves every logical entity, operation, profile, and field
//! against the compiled Registry before the executor may perform I/O. The
//! executor receives only requests derived by this module and already-verified
//! synthetic claims. It cannot accept a caller URL, SQL fragment, physical
//! identifier, credential, or arbitrary header.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, ETAG, IF_MATCH};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use axum::Router;
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use registry_platform_httpsec::{response_trace_id, TraceId};
use registry_platform_oidc::JwksFetcher;
use registry_platform_yaml::{
    shape_union, tagged_union, ApiVersion, Diagnostic, EnvelopeRule, Expect, FormatSpec, Node,
    RemovedKey, Report, RetiredApiVersion, Severity, Source, UniqueList,
};
#[cfg(feature = "schema")]
use registry_platform_yaml::{BoundedU32, LocalId};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tower::Service as _;
use zeroize::Zeroizing;

mod proposals;
mod refusal;
use proposals::ProposalJourneyOperation;
pub use refusal::StepRefusal;
use refusal::{explain_unknown_members, member, names, refuse, refuse_key};

use crate::api::{HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture};
use crate::api::{VerifiedClaimValue, VerifiedRequestClaims};
use crate::auth::{AuthenticatorIssuer, RegistryAuthenticator};
use crate::compiler::{compile_project_with_assets, module_digest_with_assets, CompileProfile};
use crate::contract::{parse_module_yaml, parse_project_yaml, ModuleAssetSource};
use crate::contract::{AccessProfileSource, ConstraintSource, LookupValueOrigin, Operation};
use crate::data::{validate_field_value, DataImportOperation, DataImportPlan, FieldValue};
use crate::derived_sql::MAX_DERIVED_SQL_BYTES;
use crate::event_destination::EventDestinationActivationError;
use crate::field_encryption::FieldEncryptionService;
use crate::import_authority::{
    ImportAuthorityCloseRequest, ImportAuthorityOpenRequest, ImportAuthorityOperatorService,
};
use crate::literal_text::{LiteralText, WRITE_THE_VALUE};
use crate::model::CompiledRoute;
use crate::model::{
    ActionRouteKind, CompiledAction, CompiledActionPermission, CompiledActionRoute,
};
use crate::model::{CompiledQueryKind, CompiledQueryOperation, CompiledRegistry, HttpMethod};
#[cfg(any(test, feature = "postgres-test"))]
use crate::package::VerifiedPackage;
use crate::package::{
    PackageCompileProfile, PackageFileRole, PreparedPackage, FIXTURE_JOURNEYS_PATH,
    MAX_RHAI_PLANNER_SOURCE_BYTES,
};
use crate::postgres::{
    PostgresRecordMutationService, PostgresRecordReadService, PostgresRevisionReadService,
    PreparedSchemaTestCatalogVerifier, PreparedSchemaTestDatabase, RuntimePool,
};
use crate::problem::ProblemCode;
use crate::runtime_config::{RuntimeConfig, RuntimeConfigError};
#[cfg(feature = "postgres-test")]
use crate::startup::PreparedServer;

/// The journeys apiVersion this release reads and `init` writes.
pub const JOURNEYS_API_VERSION: &str = "id.registrystack.org/formats/breg/journeys/v1";
/// The journeys kind.
pub const JOURNEYS_KIND: &str = "BRegJourneys";
/// The journeys format: its envelope, the header it retired, and the keys it
/// renamed (CFG-CHANGE-2).
pub const JOURNEYS_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: JOURNEYS_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(JOURNEYS_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: "registry.registrystack.org/breg-journeys/v1",
            replacement: "Start the file with `apiVersion: id.registrystack.org/formats/breg/journeys/v1` and `kind: BRegJourneys`. Use `type: create`, `get`, or `invoke` for record and immediate Action requests. Use `type: proposal` with `transition: start`, `submit`, or another supported Proposal transition; later transitions name an earlier `proposalCapture`, and optional `etagCapture` or `submissionCapture` select exact retained conditions. Rename `recordRef`, `etagRef`, and `conditionRef`, including the `recordRef` marker inside request data, to `recordCapture`, `etagCapture`, and `conditionCapture`.",
        }],
    },
    removed_keys: &[
        RemovedKey {
            pointer: "/journeys/*/steps/*/entity",
            replacement: "Rename `entity` to `recordType`, keeping the same Record type reference.",
        },
        RemovedKey {
            pointer: "/journeys/*/steps/*/request/operation",
            replacement: "Name the request form with `type:`, for example `type: create`. Proposal submission uses `type: proposal`, `transition: submit`, and `proposalCapture` naming an earlier Proposal capture.",
        },
        RemovedKey {
            pointer: "/journeys/*/steps/*/request/recordRef",
            replacement: "Rename `recordRef` to `recordCapture`.",
        },
        RemovedKey {
            pointer: "/journeys/*/steps/*/request/etagRef",
            replacement: "Rename `etagRef` to `etagCapture`.",
        },
        RemovedKey {
            pointer: "/journeys/*/steps/*/request/proposalVersionRef",
            replacement: "Rename `proposalVersionRef` to `proposalVersionCapture`.",
        },
        RemovedKey {
            pointer: "/journeys/*/steps/*/request/effectDigestRef",
            replacement: "Rename `effectDigestRef` to `effectDigestCapture`.",
        },
        RemovedKey {
            pointer: "/journeys/*/steps/*/request/preconditions/*/conditionRef",
            replacement: "Rename `conditionRef` to `conditionCapture`.",
        },
    ],
};
/// The schema-test receipt apiVersion `bregctl test` writes.
pub const RECEIPT_API_VERSION: &str = "id.registrystack.org/formats/breg/schema-test-receipt/v2";
/// The schema-test receipt kind.
pub const RECEIPT_KIND: &str = "BRegSchemaTestReceipt";
/// The schema-test receipt format and the header it retired (CFG-CHANGE-2).
pub const SCHEMA_TEST_RECEIPT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: RECEIPT_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(RECEIPT_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: "registry.registrystack.org/breg-schema-test-receipt/v2",
            replacement: "Run `bregctl test` again with this bregctl; it writes the receipt with the current header.",
        }],
    },
    removed_keys: &[],
};
const MAX_JOURNEY_FILE_BYTES: usize = 1024 * 1024;
const MAX_JOURNEYS: usize = 128;
const MAX_STEPS_PER_JOURNEY: usize = 128;
const MAX_TOTAL_STEPS: usize = 512;
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_RECEIPT_BYTES: usize = 64 * 1024;
const MAX_SOURCE_BYTES: usize = 1024 * 1024;
const MAX_IDENTIFIER_BYTES: usize = 64;
const MAX_BINDING_BYTES: usize = 256;
const MAX_BEARER_TOKEN_BYTES: usize = 32 * 1024;
const MIN_SUPPORTED_POSTGRES_MAJOR: u16 = 17;
const MAX_SUPPORTED_POSTGRES_MAJOR: u16 = 18;

type CredentialMap = BTreeMap<(String, String), Zeroizing<String>>;

/// Value-free failures while preparing the runtime used by schema tests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SchemaTestRuntimeSetupError {
    Authentication,
    Audit,
    Cursor,
    EventDestinations(EventDestinationActivationError),
    Evidence,
    ReviewAuthorities,
    ReviewAuthorityKey(String),
}

impl fmt::Display for SchemaTestRuntimeSetupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authentication => formatter.write_str("schema-test authentication setup failed"),
            Self::Audit => formatter.write_str("schema-test audit setup failed"),
            Self::Cursor => formatter.write_str("schema-test cursor setup failed"),
            Self::EventDestinations(error) => write!(formatter, "schema-test {error}"),
            Self::Evidence => {
                formatter.write_str("schema-test Evidence provider activation failed")
            }
            Self::ReviewAuthorities => {
                formatter.write_str("schema-test review authority activation failed")
            }
            Self::ReviewAuthorityKey(message) => formatter.write_str(message),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FixtureError {
    /// A value-free authoring rule with a stable machine class and the source
    /// key an author can edit. The enclosing [`FixtureError::StepFailed`]
    /// supplies the indexed journey and step location.
    AuthoringRule {
        code: &'static str,
        key: &'static str,
        message: &'static str,
    },
    JourneyTooLarge,
    JourneyShapeRefused,
    JourneyBoundsRefused,
    /// A reference the compiled Registry cannot resolve although the checks
    /// before it proved it can. No authored journey reaches it: an authored
    /// mistake is a [`FixtureError::StepRefused`].
    LogicalReferenceRefused,
    /// One authored mistake in a journey step, with its class, the member to
    /// edit, the cause and the fix.
    StepRefused(Box<StepRefusal>),
    /// An authority fact the checks before it proved. No authored journey
    /// reaches it, as for [`FixtureError::LogicalReferenceRefused`].
    AuthorityWideningRefused,
    RequestConstructionRefused,
    AuthenticationActorKindMissing,
    AuthenticationCredentialRefused,
    ResponseTooLarge,
    ResponseShapeRefused,
    ExpectationMismatch,
    /// A Proposal Get step's `waitSeconds` ran out before its response
    /// matched the step's expectation.
    ProposalWaitTimedOut {
        wait_seconds: u8,
    },
    ExecutionRefused,
    RuntimeSetup(SchemaTestRuntimeSetupError),
    CandidateBindingRefused,
    ReceiptShapeRefused,
    ReceiptBindingRefused,
    ResponseStatusMismatch {
        expected: u16,
        actual: u16,
        /// A problem code the contract registers for `actual`.
        problem_code: Option<String>,
        /// That problem's fixed detail text, or for an action refusal its
        /// refusal code; never an authored label (CFG-SEC-3).
        problem_detail: Option<String>,
    },
    /// A journeys document the shared reader refused: its diagnostics, each
    /// with a code, a path, a position, and the fix, and never an authored
    /// value (CFG-DIAG-1).
    JourneyDocument(Report),
    /// A schema-test receipt the shared reader refused, or one that is not
    /// the canonical bytes `bregctl test` writes (CFG-DIAG-1).
    ReceiptDocument(Report),
    /// A refusal that belongs to one journey rather than to one of its steps.
    JourneyRefused {
        journey_index: usize,
        journey_id: String,
        message: String,
    },
    StepFailed {
        journey_index: usize,
        step_index: usize,
        error: Box<Self>,
    },
}

impl fmt::Display for FixtureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::AuthoringRule { code, key, message } = self {
            return write!(formatter, "{code} at {key}: {message}");
        }
        if let Self::RuntimeSetup(error) = self {
            return fmt::Display::fmt(error, formatter);
        }
        if let Self::StepFailed {
            journey_index,
            step_index,
            error,
        } = self
        {
            return write!(
                formatter,
                "journeys[{journey_index}].steps[{step_index}]: {error}"
            );
        }
        if let Self::StepRefused(refusal) = self {
            return formatter.write_str(&refusal.message);
        }
        if let Self::ResponseStatusMismatch {
            expected,
            actual,
            problem_code,
            problem_detail,
        } = self
        {
            write!(
                formatter,
                "expected HTTP {expected}, received HTTP {actual}"
            )?;
            match (problem_code, problem_detail) {
                (Some(code), Some(detail)) => write!(formatter, "; problem {code}: {detail}")?,
                (Some(code), None) => write!(formatter, "; problem {code}")?,
                (None, _) => {}
            }
            return Ok(());
        }
        if let Self::JourneyDocument(report) = self {
            return write!(
                formatter,
                "the fixture journeys document was refused\n{}",
                report.render_human().trim_end()
            );
        }
        if let Self::ReceiptDocument(report) = self {
            return write!(
                formatter,
                "the schema test receipt was refused\n{}",
                report.render_human().trim_end()
            );
        }
        if let Self::JourneyRefused {
            journey_index,
            journey_id,
            message,
        } = self
        {
            return write!(
                formatter,
                "journeys[{journey_index}] `{journey_id}`: {message}"
            );
        }
        if let Self::ProposalWaitTimedOut { wait_seconds } = self {
            return write!(
                formatter,
                "fixture.proposal.wait-timed-out: the Proposal step did not complete with a matching response within waitSeconds ({wait_seconds}). Check that the Action applies automatically and that the expected fields are the applied ones"
            );
        }
        formatter.write_str(match self {
            Self::JourneyTooLarge => "the fixture journey exceeded a fixed bound",
            Self::JourneyShapeRefused => "the fixture journey shape was refused",
            Self::JourneyBoundsRefused => {
                "a journeys document declares from 1 to 128 journeys"
            }
            Self::LogicalReferenceRefused => "the fixture logical reference was refused",
            Self::AuthorityWideningRefused => "the fixture authority reference was refused",
            Self::RequestConstructionRefused => "the fixture request could not be constructed",
            Self::AuthenticationActorKindMissing => {
                "the fixture credential grants no scope and no actor kind is declared for its issuer or client"
            }
            Self::AuthenticationCredentialRefused => {
                "the fixture credential failed token verification; check its signing key, signature, issuer, audience, validity period, and client"
            }
            Self::ResponseTooLarge => "the fixture response exceeded a fixed bound",
            Self::ResponseShapeRefused => "the fixture response shape was refused",
            Self::ExpectationMismatch => "the fixture expectation did not match",
            Self::ExecutionRefused => "the fixture request execution was refused",
            Self::CandidateBindingRefused => "the schema test candidate binding was refused",
            Self::ReceiptShapeRefused => "the schema test receipt shape was refused",
            Self::ReceiptBindingRefused => "the schema test receipt binding was refused",
            Self::RuntimeSetup(_)
            | Self::StepRefused(_)
            | Self::ResponseStatusMismatch { .. }
            | Self::StepFailed { .. }
            | Self::JourneyDocument(_)
            | Self::ReceiptDocument(_)
            | Self::JourneyRefused { .. }
            | Self::ProposalWaitTimedOut { .. } => {
                unreachable!("handled above")
            }
            Self::AuthoringRule { .. } => unreachable!("handled above"),
        })
    }
}

impl std::error::Error for FixtureError {}

/// The JSON Schema of the journeys members the reader decodes. The header
/// is checked and removed before decoding, so the publisher adds it.
#[cfg(feature = "schema")]
pub fn journeys_schema() -> schemars::Schema {
    schemars::schema_for!(JourneyDocument)
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct JourneyDocument {
    /// What callers must be able to do and what must be refused. `check` only compares
    /// the steps with the project. Requests are sent only by a schema test.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
    journeys: Vec<JourneySource>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct JourneySource {
    #[serde(deserialize_with = "members::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    id: String,
    /// The requests of this journey, sent in the order written. A step can use what an
    /// earlier step captured.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
    steps: Vec<StepSource>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StepSource {
    #[serde(deserialize_with = "members::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    id: String,
    /// Named person in the development plan used to issue this step's bearer.
    #[serde(default, deserialize_with = "members::optional_local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<LocalId>"))]
    actor: Option<String>,
    /// The Action this step calls, for request types `invoke`, `target-conditions` and
    /// `proposal`. Write either `action` or `recordType`.
    #[serde(default)]
    action: Option<String>,
    /// The Record type whose Records this step works on. Write either `recordType` or
    /// `action`.
    #[serde(default, rename = "recordType")]
    entity: String,
    /// The access profile the request is sent under.
    access_profile: String,
    /// What the caller's token says. It must fit the access profile, and the token used
    /// in a schema test must say exactly the same.
    #[serde(default)]
    claims: ClaimsSource,
    request: ActionSource,
    /// What the answer must be. The step fails when the answer differs.
    expect: ExpectationSource,
    /// A name for this step's result, so that later steps can use it. Capture aliases must
    /// be unique throughout the journey, including aliases in captureResults, and the reader
    /// checks this semantic rule.
    #[serde(default, deserialize_with = "members::optional_local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<LocalId>"))]
    capture: Option<String>,
    /// Maps disclosed Action result aliases to distinct local capture aliases, so that later
    /// steps can use the Records an `invoke` made. On a Proposal `get` or `apply` step, write
    /// the id of an effect that is the Action's only one on its Record type. Capture aliases
    /// must be unique throughout the journey, including earlier captures, and the reader
    /// checks this semantic rule.
    #[serde(default, deserialize_with = "members::local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "members::local_id_map_schema")
    )]
    capture_results: BTreeMap<String, String>,
}

/// One request form. `type` names the form; the members beside it are the
/// form's own. Request bodies (`items`, `data`, `values`, `input`, and a
/// change's `value`) are the registry's HTTP API bodies, carried as written.
#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
enum ActionSource {
    /// Start a Proposal or work on one.
    Proposal {
        /// What to do, such as `start`, `submit` or `apply`. The access profile must
        /// grant it.
        #[serde(rename = "transition")]
        operation: ProposalJourneyOperation,
        /// The Proposal to work on, by the name an earlier step captured it under. Needed
        /// for every transition except `start`.
        #[serde(default, deserialize_with = "members::optional_local_id")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<LocalId>"))]
        proposal_capture: Option<String>,
        /// Send the revision from this capture instead of the one in `proposalCapture`.
        /// Use an older capture to test that an outdated change is refused.
        #[serde(default, deserialize_with = "members::optional_local_id")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<LocalId>"))]
        etag_capture: Option<String>,
        /// For `apply` only: take the submission to apply from this capture instead of
        /// `proposalCapture`.
        #[serde(default, deserialize_with = "members::optional_local_id")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<LocalId>"))]
        submission_capture: Option<String>,
        #[serde(default, deserialize_with = "members::http_object")]
        #[cfg_attr(
            feature = "schema",
            schemars(schema_with = "members::http_object_schema")
        )]
        input: Map<String, Value>,
        /// The key that lets BReg recognise a repeated request. Omit it and the test
        /// makes one for the step. Refused on transitions that take no key, such as
        /// `get`.
        #[serde(default)]
        idempotency_key: Option<String>,
        /// The text a `message` step writes to the Proposal's thread.
        #[serde(default)]
        text: Option<String>,
        /// On a Get step, how long the schema test runs the built-in
        /// application executor and reads the Proposal again until the
        /// response matches the step's expectation.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(with = "Option<BoundedU32<1, 60>>"))]
        wait_seconds: Option<u8>,
    },
    /// Load Records through an ingestion run.
    Import {
        /// The Records to load, at least one.
        #[serde(deserialize_with = "members::http_objects")]
        #[cfg_attr(
            feature = "schema",
            schemars(schema_with = "members::http_objects_schema")
        )]
        items: Vec<Map<String, Value>>,
    },
    /// Create one Record.
    Create {
        #[serde(deserialize_with = "members::http_object")]
        #[cfg_attr(
            feature = "schema",
            schemars(schema_with = "members::http_object_schema")
        )]
        data: Map<String, Value>,
    },
    /// Read one Record by its id.
    Get {
        /// The Record to read, by the name an earlier step captured it under.
        record_capture: String,
    },
    /// List the Records in the caller's row reach.
    List {},
    /// List Records with chosen fields, a page size, a count or a map rectangle.
    Query {
        /// The fields to return. The access profile must be able to read each of them.
        #[serde(default)]
        select: UniqueList<String>,
        /// The most Records to return, from 1 to 100.
        #[serde(default, deserialize_with = "members::top")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<BoundedU32<1, 100>>"))]
        top: Option<u16>,
        /// Also ask for the total number of matching Records. The access profile needs
        /// `allowCount: true`. Defaults to false.
        #[serde(default)]
        count: bool,
        /// Return only Records inside this rectangle on the map. The access profile needs
        /// `spatialQueries.bbox`.
        #[serde(default)]
        bbox: Option<BboxSource>,
    },
    /// Find one Record by exact values.
    Lookup {
        /// Names one of the Record type's lookups that the access profile grants.
        selector: String,
        #[serde(default, deserialize_with = "members::http_object")]
        #[cfg_attr(
            feature = "schema",
            schemars(schema_with = "members::http_object_schema")
        )]
        values: Map<String, Value>,
    },
    /// Read the Records related to one Record.
    ReadPath {
        /// Names one of the Record type's `readPaths` that the access profile grants.
        path: String,
        /// The Record to start from, by the name an earlier step captured it under.
        record_capture: String,
        /// The fields to return. The access profile must be able to read each of them
        /// through this path.
        #[serde(default)]
        select: UniqueList<String>,
        /// The most Records to return, from 1 to 100.
        #[serde(default, deserialize_with = "members::top")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<BoundedU32<1, 100>>"))]
        top: Option<u16>,
        /// Also ask for the total number of related Records. The access profile needs
        /// `allowCount: true` on this path. Defaults to false.
        #[serde(default)]
        count: bool,
    },
    /// Change fields of one Record.
    Patch {
        /// The Record to change, by the name an earlier step captured it under.
        record_capture: String,
        /// The capture whose revision the change is based on. Use an older capture to
        /// test that an outdated change is refused.
        etag_capture: String,
        /// The fields to change. At least one, and each field only once.
        changes: Vec<FieldChangeSource>,
    },
    /// Write several Records in one request.
    Batch {
        /// The Records to write. At most as many as the Record type's
        /// `batch.maximumItems`.
        items: Vec<BatchItemSource>,
    },
    /// Ask which revision of each Record an `invoke` would change. Give this step a
    /// `capture` and name it in the `preconditions` of the `invoke`.
    TargetConditions {
        #[serde(default, deserialize_with = "members::http_object")]
        #[cfg_attr(
            feature = "schema",
            schemars(schema_with = "members::http_object_schema")
        )]
        input: Map<String, Value>,
    },
    /// Invoke an immediate Action.
    Invoke {
        #[serde(default, deserialize_with = "members::http_object")]
        #[cfg_attr(
            feature = "schema",
            schemars(schema_with = "members::http_object_schema")
        )]
        input: Map<String, Value>,
        /// The revision the caller saw of each Record the Action changes, by input name.
        /// An Action that requires them is refused when one is missing.
        #[serde(default, deserialize_with = "members::external_id_map")]
        #[cfg_attr(
            feature = "schema",
            schemars(
                schema_with = "members::external_id_map_schema::<ImmediateActionPreconditionSource>"
            )
        )]
        preconditions: BTreeMap<String, ImmediateActionPreconditionSource>,
        /// The key that lets BReg recognise a repeated request. Omit it and the test
        /// makes one for the step.
        #[serde(default)]
        idempotency_key: Option<String>,
    },
}
tagged_union!(ActionSource);

impl ActionSource {
    /// Copy each request body from the document the request was read from.
    /// `body` answers a pointer relative to the request. The reader checked
    /// each body's node kind only; the registry's HTTP API reads its members.
    fn fill_bodies(&mut self, body: &dyn Fn(&str) -> Option<Value>) {
        match self {
            Self::Proposal { input, .. } => fill_object(input, body("/input")),
            Self::Import { items } => {
                for (index, item) in items.iter_mut().enumerate() {
                    fill_object(item, body(&format!("/items/{index}")));
                }
            }
            Self::Create { data } => fill_object(data, body("/data")),
            Self::Lookup { values, .. } => fill_object(values, body("/values")),
            Self::Patch { changes, .. } => {
                for (index, change) in changes.iter_mut().enumerate() {
                    if let Some(value) = body(&format!("/changes/{index}/value")) {
                        change.value = value;
                    }
                }
            }
            Self::Batch { items } => {
                for (index, item) in items.iter_mut().enumerate() {
                    let BatchItemSource::Create { data } = item;
                    fill_object(data, body(&format!("/items/{index}/data")));
                }
            }
            Self::TargetConditions { input } | Self::Invoke { input, .. } => {
                fill_object(input, body("/input"));
            }
            Self::Get { .. } | Self::List {} | Self::Query { .. } | Self::ReadPath { .. } => {}
        }
    }

    fn operation(&self) -> Operation {
        match self {
            Self::Proposal { .. } => Operation::Invoke,
            Self::Import { .. } => Operation::Import,
            Self::Create { .. } => Operation::Create,
            Self::Get { .. } => Operation::Get,
            Self::List { .. } | Self::Query { .. } | Self::ReadPath { .. } => Operation::List,
            Self::Lookup { .. } => Operation::Lookup,
            Self::Patch { .. } => Operation::Patch,
            Self::Batch { .. } => Operation::Batch,
            Self::TargetConditions { .. } | Self::Invoke { .. } => Operation::Invoke,
        }
    }

    fn route_id(&self, entity_id: &str) -> String {
        let suffix = match self {
            Self::Proposal { .. } => "proposal".to_owned(),
            Self::Import { .. } => "import".to_owned(),
            Self::Create { .. } => "create".to_owned(),
            Self::Get { .. } => "get".to_owned(),
            Self::List { .. } | Self::Query { .. } => "list".to_owned(),
            Self::Lookup { .. } => "lookup".to_owned(),
            Self::ReadPath { path, .. } => format!("path.{path}"),
            Self::Patch { .. } => "patch".to_owned(),
            Self::Batch { .. } => "batch".to_owned(),
            Self::TargetConditions { .. } => "target-conditions".to_owned(),
            Self::Invoke { .. } => "invoke".to_owned(),
        };
        format!("records.{entity_id}.{suffix}")
    }
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ImmediateActionPreconditionSource {
    /// Send this exact BReg ETag, with its quotation marks. Write either `ifMatch` or
    /// `conditionCapture`.
    #[serde(default)]
    if_match: Option<String>,
    /// Take the revision from an earlier `target-conditions` step, by the name it was
    /// captured under. Write either `conditionCapture` or `ifMatch`.
    #[serde(default)]
    condition_capture: Option<String>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FieldChangeSource {
    /// The field to change. The access profile must be able to write it.
    field: String,
    #[serde(deserialize_with = "members::http_value")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "members::http_value_schema")
    )]
    value: Value,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct BboxSource {
    /// The western edge in quoted decimal degrees, from -180 to 180. It cannot be greater
    /// than `east`.
    west: String,
    /// The southern edge in quoted decimal degrees, from -90 to 90. It cannot be greater
    /// than `north`.
    south: String,
    /// The eastern edge in quoted decimal degrees, from -180 to 180.
    east: String,
    /// The northern edge in quoted decimal degrees, from -90 to 90.
    north: String,
}

impl BboxSource {
    fn query_value(&self) -> String {
        format!("{},{},{},{}", self.west, self.south, self.east, self.north)
    }
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
enum BatchItemSource {
    /// Create one Record.
    Create {
        #[serde(deserialize_with = "members::http_object")]
        #[cfg_attr(
            feature = "schema",
            schemars(schema_with = "members::http_object_schema")
        )]
        data: Map<String, Value>,
    },
}
tagged_union!(BatchItemSource);

#[derive(Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ClaimsSource {
    /// The caller's value of the token claim the access profile names in
    /// `principalClaim`. Every step needs it.
    #[serde(default)]
    principal: Option<String>,
    /// The scopes in the token. Only scopes the access profile requires and the standard
    /// OpenID Connect ones are accepted. A step that expects success needs all required
    /// ones.
    #[serde(default)]
    scopes: UniqueList<String>,
    /// The purpose in the token. It must be one of the access profile's
    /// `requiredPurposes`, and is left out when the profile has none.
    #[serde(default)]
    purpose: Option<String>,
    /// The token claims that the access profile's row boundaries read, each with its
    /// value. Any other claim is refused. A step that expects success needs all of them.
    #[serde(default, deserialize_with = "members::external_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "members::external_id_map_schema::<DirectClaimSource>")
    )]
    direct_claims: BTreeMap<String, DirectClaimSource>,
    /// The kind of caller. It must equal the access profile's `actorKind`, and is left
    /// out when the profile has none.
    #[serde(default)]
    actor_kind: Option<crate::contract::ActorKindSource>,
    /// The OAuth client that asked for the token. It must be one of the access profile's
    /// `requesterClients`. An agent always needs one.
    #[serde(default)]
    requester_client: Option<String>,
    /// The agent that acts for `principal`. Needed under a profile with `actorKind:
    /// agent` and refused under any other.
    #[serde(default)]
    actor_subject: Option<String>,
}

impl ClaimsSource {
    /// The full authored scope set, for exact credential binding.
    fn scope_set(&self) -> BTreeSet<String> {
        self.scopes.iter().cloned().collect()
    }
}

#[derive(Clone)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged))]
enum DirectClaimSource {
    String(String),
    StringSet(Vec<String>),
}
shape_union!(DirectClaimSource {
    scalar => String,
    list => StringSet
});

impl DirectClaimSource {
    fn verified_value(&self) -> Result<VerifiedClaimValue, FixtureError> {
        let values = match self {
            Self::String(value) => std::slice::from_ref(value),
            Self::StringSet(values) => values.as_slice(),
        };
        if values.iter().any(|value| value.len() > MAX_BINDING_BYTES) {
            return Err(FixtureError::AuthorityWideningRefused);
        }
        match self {
            Self::String(value) => VerifiedClaimValue::direct_string(value.clone()),
            Self::StringSet(values) => VerifiedClaimValue::direct_string_set(values.clone()),
        }
        .map_err(|_| FixtureError::AuthorityWideningRefused)
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
enum ExpectedOutcome {
    Success,
    Refusal,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ExpectationSource {
    /// `success` or `refusal`. A step that expects a refusal fails when the request is
    /// allowed.
    outcome: ExpectedOutcome,
    /// The exact HTTP status of the answer.
    #[serde(deserialize_with = "members::status")]
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU32<100, 599>"))]
    status: u16,
    #[serde(default, deserialize_with = "members::http_object")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "members::http_object_schema")
    )]
    fields: Map<String, Value>,
    /// How many Records a `list` returns, or how many results a `batch` gives, from 0 to
    /// 100. Needed for a `batch`. A `list` needs `count` or `members`.
    #[serde(default, deserialize_with = "members::count")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<BoundedU32<0, 100>>"))]
    count: Option<usize>,
    /// The Records a `list` returns, no more and no fewer and in any order, each by the
    /// name an earlier step captured it under. An empty mapping expects none. Omit to
    /// check only how many there are.
    #[serde(default, deserialize_with = "members::optional_local_id_keyed_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "members::local_id_keyed_map_schema::<CollectionMemberExpectationSource>"
        )
    )]
    members: Option<BTreeMap<String, CollectionMemberExpectationSource>>,
    /// The problem code of the refusal, such as `resource.not-found`. Every refusal needs
    /// one that BReg gives with this `status`.
    #[serde(default)]
    problem_code: Option<String>,
    /// The code the Action's script gave for refusing. Write it only with `problemCode:
    /// action.refused`, which needs it.
    #[serde(default)]
    refusal_code: Option<String>,
    /// With `fieldId`, the field whose `pattern` refused the write. Write both or
    /// neither, and only with `problemCode: field.rule-failed`.
    #[serde(default)]
    #[serde(rename = "recordType")]
    entity_id: Option<String>,
    /// The field whose `pattern` refused the write, by field id. Write it together with
    /// `recordType`.
    #[serde(default)]
    field_id: Option<String>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CollectionMemberExpectationSource {
    #[serde(default, deserialize_with = "members::http_object")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "members::http_object_schema")
    )]
    fields: Map<String, Value>,
}

impl ExpectationSource {
    /// Copy the expected fields from the document, as
    /// [`ActionSource::fill_bodies`] does for request bodies.
    fn fill_bodies(&mut self, body: &dyn Fn(&str) -> Option<Value>) {
        fill_object(&mut self.fields, body("/fields"));
        if let Some(members) = &mut self.members {
            for (capture, member) in members {
                fill_object(
                    &mut member.fields,
                    body(&format!("/members/{capture}/fields")),
                );
            }
        }
    }
}

fn fill_object(target: &mut Map<String, Value>, value: Option<Value>) {
    if let Some(Value::Object(object)) = value {
        *target = object;
    }
}

/// Member decoders that read a value through a shared reader type and keep
/// the field's own Rust type, so a refusal carries the reader's code and
/// position (CFG-QTY-4, CFG-ID-1, CFG-ID-2, CFG-VAL-6).
mod members {
    use std::collections::BTreeMap;

    use registry_platform_yaml::{BoundedU32, ExternalId, Invalid, LocalId};
    use serde::de::IgnoredAny;
    use serde::{Deserialize, Deserializer};
    use serde_json::{Map, Value};

    pub(super) fn local_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        LocalId::deserialize(deserializer).map(LocalId::into_string)
    }

    pub(super) fn optional_local_id<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<String>, D::Error> {
        local_id(deserializer).map(Some)
    }

    pub(super) fn local_id_map<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<String, String>, D::Error> {
        let map = BTreeMap::<LocalId, LocalId>::deserialize(deserializer)?;
        Ok(map
            .into_iter()
            .map(|(key, value)| (key.into_string(), value.into_string()))
            .collect())
    }

    pub(super) fn optional_local_id_keyed_map<'de, D, V>(
        deserializer: D,
    ) -> Result<Option<BTreeMap<String, V>>, D::Error>
    where
        D: Deserializer<'de>,
        V: Deserialize<'de>,
    {
        let map = BTreeMap::<LocalId, V>::deserialize(deserializer)?;
        Ok(Some(
            map.into_iter()
                .map(|(key, value)| (key.into_string(), value))
                .collect(),
        ))
    }

    pub(super) fn external_id_map<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<String, V>, D::Error> {
        let map = BTreeMap::<ExternalId, V>::deserialize(deserializer)?;
        Ok(map
            .into_iter()
            .map(|(key, value)| (key.into_string(), value))
            .collect())
    }

    pub(super) fn status<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u16, D::Error> {
        let status = BoundedU32::<100, 599>::deserialize(deserializer)?;
        u16::try_from(status.get()).map_err(|_| Invalid::out_of_range(100, 599).into_error())
    }

    pub(super) fn count<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<usize>, D::Error> {
        let count = BoundedU32::<0, 100>::deserialize(deserializer)?;
        usize::try_from(count.get())
            .map(Some)
            .map_err(|_| Invalid::out_of_range(0, 100).into_error())
    }

    pub(super) fn top<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u16>, D::Error> {
        let top = BoundedU32::<1, 100>::deserialize(deserializer)?;
        u16::try_from(top.get())
            .map(Some)
            .map_err(|_| Invalid::out_of_range(1, 100).into_error())
    }

    pub(super) fn postgres_major<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<u16, D::Error> {
        const MIN: u32 = super::MIN_SUPPORTED_POSTGRES_MAJOR as u32;
        const MAX: u32 = super::MAX_SUPPORTED_POSTGRES_MAJOR as u32;
        let major = BoundedU32::<MIN, MAX>::deserialize(deserializer)?;
        u16::try_from(major.get()).map_err(|_| Invalid::out_of_range(MIN, MAX).into_error())
    }

    /// A request or expectation body: the reader checks that it is a
    /// mapping, and the body itself is copied from the document afterwards
    /// (see `ActionSource::fill_bodies`), because the registry's HTTP API
    /// reads its members, null included.
    pub(super) fn http_object<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Map<String, Value>, D::Error> {
        BTreeMap::<String, IgnoredAny>::deserialize(deserializer)?;
        Ok(Map::new())
    }

    pub(super) fn http_objects<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Map<String, Value>>, D::Error> {
        let items = Vec::<BTreeMap<String, IgnoredAny>>::deserialize(deserializer)?;
        Ok(vec![Map::new(); items.len()])
    }

    pub(super) fn http_value<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Value, D::Error> {
        IgnoredAny::deserialize(deserializer)?;
        Ok(Value::Null)
    }

    #[cfg(feature = "schema")]
    const HTTP_BODY: &str = "A body of the registry's own HTTP API, carried as written: the registry reads its members, and null clears a field.";

    #[cfg(feature = "schema")]
    pub(super) fn http_object_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "object",
            "description": HTTP_BODY,
            "x-registry-foreign": "breg-http-api",
        })
    }

    #[cfg(feature = "schema")]
    pub(super) fn http_objects_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "array",
            "items": {
                "type": "object",
                "description": HTTP_BODY,
                "x-registry-foreign": "breg-http-api",
            },
        })
    }

    #[cfg(feature = "schema")]
    pub(super) fn http_value_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": HTTP_BODY,
            "x-registry-foreign": "breg-http-api",
        })
    }

    #[cfg(feature = "schema")]
    pub(super) fn local_id_map_schema(
        generator: &mut schemars::SchemaGenerator,
    ) -> schemars::Schema {
        let names = generator.subschema_for::<LocalId>();
        schemars::json_schema!({
            "type": "object",
            "propertyNames": names,
            "additionalProperties": generator.subschema_for::<LocalId>(),
        })
    }

    #[cfg(feature = "schema")]
    pub(super) fn local_id_keyed_map_schema<V: schemars::JsonSchema>(
        generator: &mut schemars::SchemaGenerator,
    ) -> schemars::Schema {
        let names = generator.subschema_for::<LocalId>();
        schemars::json_schema!({
            "type": "object",
            "maxProperties": 100,
            "propertyNames": names,
            "additionalProperties": generator.subschema_for::<V>(),
        })
    }

    #[cfg(feature = "schema")]
    pub(super) fn external_id_map_schema<V: schemars::JsonSchema>(
        generator: &mut schemars::SchemaGenerator,
    ) -> schemars::Schema {
        let names = generator.subschema_for::<ExternalId>();
        schemars::json_schema!({
            "type": "object",
            "propertyNames": names,
            "additionalProperties": generator.subschema_for::<V>(),
        })
    }
}

/// A complete journey suite that has been resolved against one exact compiled
/// Registry. Its internals are private so execution cannot substitute paths or
/// authority material after structural preflight.
#[derive(Clone)]
pub struct ValidatedFixtureJourneys {
    registry_revision: String,
    file_sha256: String,
    file_bytes: Vec<u8>,
    journeys: Vec<ValidatedJourney>,
}

impl fmt::Debug for ValidatedFixtureJourneys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedFixtureJourneys")
            .field("journey_count", &self.journeys.len())
            .field(
                "step_count",
                &self
                    .journeys
                    .iter()
                    .map(|journey| journey.steps.len())
                    .sum::<usize>(),
            )
            .finish_non_exhaustive()
    }
}

impl ValidatedFixtureJourneys {
    pub fn journey_ids(&self) -> Vec<&str> {
        self.journeys
            .iter()
            .map(|journey| journey.id.as_str())
            .collect()
    }

    pub fn file_sha256(&self) -> &str {
        &self.file_sha256
    }

    /// Journey, step, profile and authored actor for each validated request.
    pub fn actor_steps(&self) -> impl Iterator<Item = (&str, &str, &str, Option<&str>)> {
        self.journeys.iter().flat_map(|journey| {
            journey.steps.iter().map(|step| {
                (
                    journey.id.as_str(),
                    step.id.as_str(),
                    step.access_profile.as_str(),
                    step.actor.as_deref(),
                )
            })
        })
    }
}

#[derive(Clone)]
struct ValidatedJourney {
    id: String,
    steps: Vec<ValidatedStep>,
}

#[derive(Clone)]
struct ValidatedStep {
    id: String,
    actor: Option<String>,
    entity: Option<String>,
    action_id: Option<String>,
    access_profile: String,
    claims: ClaimsSource,
    route: FixtureRoute,
    profile: AccessProfileSource,
    response_readable_fields: BTreeSet<String>,
    action: ActionSource,
    expect: ExpectationSource,
    problem_bindings: FixtureProblemBindings,
    capture: Option<String>,
    /// Result captures: for an Invoke, alias by effect ID; for a Proposal
    /// step, alias by the effect's Record type, which validation proved names
    /// that effect alone, since result links carry no effect ID.
    capture_results: BTreeMap<String, String>,
    /// For a request that can change a hierarchy parent, the Record types
    /// whose counts its `hierarchyMove` answer may name.
    hierarchy_move: Option<BTreeSet<String>>,
}

#[derive(Clone)]
struct RowLocalConstraintBinding {
    field_path: String,
    rule: &'static str,
    constraint: Map<String, Value>,
}

#[derive(Clone, Default)]
struct FixtureProblemBindings {
    refusal_label: Option<String>,
    /// The `(reason, label)` pairs of the Action's guards, so a refusal may
    /// carry a guard's authored label as its `detail`.
    guard_labels: BTreeSet<(String, String)>,
    refusal_field_paths: BTreeSet<String>,
    request_field_paths: BTreeSet<String>,
    /// A record step's refusal may name one closed record location instead
    /// of an action location.
    record_request_locations: bool,
    /// `(entity_id, field_id, field_path)` for an authored pattern refusal.
    pattern_field: Option<(String, String, String)>,
    /// Each row-local constraint or conditional field rule a direct record
    /// write, or a conditional field rule a Proposal Submit, may name in a
    /// `field.rule-failed`, keyed by Record type and constraint id, with the
    /// exact members the runtime adds. It is bound only when the step's
    /// profile reads every field it references, and for a Submit every field
    /// that a conditional rule of the Record type references. A stored pattern
    /// is bound for every write, whatever the profile reads.
    row_local_constraints: BTreeMap<(String, String), RowLocalConstraintBinding>,
    /// Each `(fieldPath, rule)` an Action may answer for a conditional rule
    /// that one of its inputs breaks. The rule is absent when it comes from a
    /// Record field rule that the step's profile cannot read, or may not read
    /// on the existing Record that a Proposal changes.
    action_input_rules: BTreeSet<(String, Option<&'static str>)>,
}

#[derive(Clone)]
enum FixtureRoute {
    Proposal(String),
    Entity(CompiledRoute),
    Action(CompiledActionRoute),
}

impl FixtureRoute {
    fn path(&self) -> &str {
        match self {
            Self::Proposal(path) => path,
            Self::Entity(route) => &route.path,
            Self::Action(route) => &route.path,
        }
    }
}

#[derive(Clone)]
struct CaptureSource {
    proposal_action: Option<String>,
    entity: Option<String>,
    has_etag: bool,
    condition_map: bool,
}

/// Read a journeys document through the shared reader: the envelope, every
/// unknown or renamed key, and each member's grammar, reported with its
/// position and never with an authored value. Request and expectation bodies
/// are then copied from the document, because the registry's HTTP API, not
/// this format, reads their members.
fn read_journey_document(bytes: &[u8]) -> Result<JourneyDocument, FixtureError> {
    let decoded = registry_platform_yaml::Reader::new(FIXTURE_JOURNEYS_PATH)
        .with_hook(&mut LiteralText {
            remedy: WRITE_THE_VALUE,
        })
        .decode::<JourneyDocument>(bytes, &Expect::one(&JOURNEYS_FORMAT))
        .map_err(|report| FixtureError::JourneyDocument(explain_unknown_members(report)))?;
    let root = decoded.document.root();
    let mut document = decoded.value;
    for (journey_index, journey) in document.journeys.iter_mut().enumerate() {
        for (step_index, step) in journey.steps.iter_mut().enumerate() {
            let step_pointer = format!("/journeys/{journey_index}/steps/{step_index}");
            let request = |pointer: &str| {
                root.pointer(&format!("{step_pointer}/request{pointer}"))
                    .map(Node::to_json_value)
            };
            step.request.fill_bodies(&request);
            let expect = |pointer: &str| {
                root.pointer(&format!("{step_pointer}/expect{pointer}"))
                    .map(Node::to_json_value)
            };
            step.expect.fill_bodies(&expect);
            if let Err(error) = validate_refusal_pair(&step.expect) {
                let FixtureError::AuthoringRule { code, key, message } = error else {
                    unreachable!("refusal-pair checks return an authoring rule")
                };
                let (member, suggested_action) = match key {
                    "expect.problemCode" => (
                        "problemCode",
                        "Set expect.problemCode to action.refused beside expect.refusalCode.",
                    ),
                    "expect.refusalCode" => (
                        "refusalCode",
                        "Set expect.refusalCode to a refusal declared by the selected Action plan.",
                    ),
                    _ => unreachable!("refusal-pair checks name an expectation member"),
                };
                let member_pointer = format!("{step_pointer}/expect/{member}");
                let expectation_pointer = format!("{step_pointer}/expect");
                let missing = code.ends_with("-required");
                let diagnostic_pointer = if missing {
                    expectation_pointer.as_str()
                } else {
                    member_pointer.as_str()
                };
                let mut diagnostic = decoded.document.diagnostic_at_value(
                    registry_platform_yaml::Severity::Error,
                    if missing {
                        "config.missing-key"
                    } else {
                        "config.invalid-value"
                    },
                    diagnostic_pointer,
                    message,
                    suggested_action,
                );
                if missing {
                    diagnostic.path = member_pointer;
                }
                return Err(FixtureError::JourneyDocument(
                    decoded.document.report_with(vec![diagnostic]),
                ));
            }
        }
    }
    Ok(document)
}

/// Decode a journeys document a caller already read through the shared
/// reader: every unknown key and each member's grammar, reported under the
/// name the caller read it by. The references are resolved by
/// [`validate_fixture_journeys`].
pub fn check_journeys_document(document: &registry_platform_yaml::Document) -> Result<(), Report> {
    document
        .decode::<JourneyDocument>()
        .map(|_| ())
        .map_err(explain_unknown_members)
}

/// One journey step's identity, the access profile it runs under, and the
/// caller claims it asks for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JourneyStepProfile {
    pub journey_id: String,
    pub step_id: String,
    pub access_profile: String,
    /// The step's authored development person, when present.
    pub actor: Option<String>,
    /// The step's `claims.scopes`, or `None` when it writes no `scopes`.
    pub scopes: Option<Vec<String>>,
    /// The step's `claims.purpose`.
    pub purpose: Option<String>,
}

/// Read the steps of a journeys document through the shared reader, without
/// resolving them against a registry, so local tooling can bind each step to
/// a client by its profile.
pub fn journey_step_profiles(bytes: &[u8]) -> Result<Vec<JourneyStepProfile>, FixtureError> {
    if bytes.is_empty() || bytes.len() > MAX_JOURNEY_FILE_BYTES {
        return Err(FixtureError::JourneyTooLarge);
    }
    let decoded = registry_platform_yaml::Reader::new(FIXTURE_JOURNEYS_PATH)
        .with_hook(&mut LiteralText {
            remedy: WRITE_THE_VALUE,
        })
        .decode::<JourneyDocument>(bytes, &Expect::one(&JOURNEYS_FORMAT))
        .map_err(|report| FixtureError::JourneyDocument(explain_unknown_members(report)))?;
    let root = decoded.document.root();
    let mut profiles = Vec::new();
    for (journey_index, journey) in decoded.value.journeys.into_iter().enumerate() {
        for (step_index, step) in journey.steps.into_iter().enumerate() {
            let claims = root
                .pointer(&format!(
                    "/journeys/{journey_index}/steps/{step_index}/claims"
                ))
                .map(Node::to_json_value);
            let declares_scopes = claims
                .as_ref()
                .and_then(Value::as_object)
                .is_some_and(|claims| claims.contains_key("scopes"));
            profiles.push(JourneyStepProfile {
                journey_id: journey.id.clone(),
                step_id: step.id,
                access_profile: step.access_profile,
                actor: step.actor,
                scopes: declares_scopes.then(|| step.claims.scopes.into_vec()),
                purpose: step.claims.purpose,
            });
        }
    }
    Ok(profiles)
}

/// Parse and resolve all journey references before any request executor is
/// called. A document the reader refuses carries the reader's diagnostics;
/// later refusals name a journey or a step and no authored value.
pub fn validate_fixture_journeys(
    bytes: &[u8],
    registry: &CompiledRegistry,
) -> Result<ValidatedFixtureJourneys, FixtureError> {
    if bytes.is_empty() || bytes.len() > MAX_JOURNEY_FILE_BYTES {
        return Err(FixtureError::JourneyTooLarge);
    }
    let document = read_journey_document(bytes)?;
    if document.journeys.is_empty() || document.journeys.len() > MAX_JOURNEYS {
        return Err(FixtureError::JourneyBoundsRefused);
    }

    let mut journey_ids = BTreeSet::new();
    let mut total_steps = 0usize;
    let mut journeys = Vec::with_capacity(document.journeys.len());
    for (journey_index, journey) in document.journeys.into_iter().enumerate() {
        let mut step_ids = BTreeSet::new();
        let mut capture_ids = BTreeSet::new();
        let mut capture_sources = BTreeMap::new();
        let journey_refusal = |message: String| FixtureError::JourneyRefused {
            journey_index,
            journey_id: journey.id.clone(),
            message,
        };
        if !valid_stable_id(&journey.id) {
            return Err(journey_refusal(format!(
                "the journey id is not a stable identifier: it starts with a lower-case letter and holds only lower-case letters, digits, and hyphens, in at most {MAX_IDENTIFIER_BYTES} bytes"
            )));
        }
        if !journey_ids.insert(journey.id.clone()) {
            return Err(journey_refusal(
                "an earlier journey already declares this id: journey ids are unique in one document".to_owned(),
            ));
        }
        if journey.steps.is_empty() || journey.steps.len() > MAX_STEPS_PER_JOURNEY {
            return Err(journey_refusal(format!(
                "the journey declares {} steps: a journey declares at least one step and at most {MAX_STEPS_PER_JOURNEY}",
                journey.steps.len()
            )));
        }
        total_steps = total_steps
            .checked_add(journey.steps.len())
            .ok_or_else(|| {
                journey_refusal(format!(
                    "the document declares more than {MAX_TOTAL_STEPS} steps in total"
                ))
            })?;
        if total_steps > MAX_TOTAL_STEPS {
            return Err(journey_refusal(format!(
                "the document declares {total_steps} steps in total: a document declares at most {MAX_TOTAL_STEPS}"
            )));
        }
        let mut steps = Vec::with_capacity(journey.steps.len());
        for (step_index, step) in journey.steps.into_iter().enumerate() {
            let step_failure = |error| FixtureError::StepFailed {
                journey_index,
                step_index,
                error: Box::new(error),
            };
            let validated_step = (|| -> Result<ValidatedStep, FixtureError> {
                if !valid_stable_id(&step.id) {
                    return Err(refuse(
                        "breg.journeys.step-id-invalid",
                        "/id",
                        "the step id is not a stable identifier: it starts with a lower-case letter and holds only lower-case letters, digits, and hyphens",
                        "Rename the step with lower-case letters, digits, and hyphens.",
                    ));
                }
                if !step_ids.insert(step.id.clone()) {
                    return Err(refuse(
                        "breg.journeys.step-id-duplicate",
                        "/id",
                        "an earlier step of this journey already declares this id",
                        "Give each step of the journey its own id.",
                    ));
                }
                if let ActionSource::Proposal { .. } = &step.request {
                    validate_proposal_expectation_rule(&step)?;
                    return proposals::validate_step(
                        step,
                        registry,
                        &mut capture_sources,
                        &mut capture_ids,
                    );
                }
                let step_entity = (!step.entity.is_empty()).then_some(step.entity.as_str());
                let step_action = step.action.as_deref();
                if step_entity.is_some() == step_action.is_some() {
                    return Err(refuse(
                        "breg.journeys.step-target",
                        "",
                        "the step names both a Record type and an Action, or neither",
                        "Keep `recordType` for a request on Records, or `action` for an `invoke`, `target-conditions` or `proposal` request.",
                    ));
                }
                if step_entity.is_some_and(|entity| !registry.entities().contains_key(entity)) {
                    return Err(unknown_record_type(registry));
                }
                validate_action_references(&step.request, &capture_sources, step_entity)?;
                let capture = step.capture.clone();
                if let Some(identifier) = capture.as_deref() {
                    declare_capture(identifier, "/capture".to_owned(), &mut capture_ids)?;
                }
                for (result, identifier) in &step.capture_results {
                    declare_capture(
                        identifier,
                        member("/captureResults", result),
                        &mut capture_ids,
                    )?;
                }
                let operation = step.request.operation();
                let (
                    entity_id,
                    action_id,
                    route,
                    profile,
                    response_readable_fields,
                    action,
                    expect,
                    capture_result_entities,
                ) = if let Some(action_id) = step_action {
                    let action = registry
                        .actions()
                        .actions
                        .iter()
                        .find(|action| action.id == action_id)
                        .ok_or_else(|| unknown_action(registry))?;
                    let route_kind = immediate_action_route_kind(&step.request)?;
                    let route = immediate_action_route(
                        registry,
                        action,
                        route_kind,
                        &step.access_profile,
                    )?;
                    let grant = action
                        .permissions
                        .iter()
                        .find(|grant| grant.profile_id == step.access_profile)
                        .ok_or(FixtureError::LogicalReferenceRefused)?;
                    let profile = action_profile_from_grant(grant)?;
                    validate_claims(&step.claims, &profile, step.expect.outcome)?;
                    validate_immediate_action_fields(
                        &step.request,
                        action,
                        &capture_sources,
                        step.expect.outcome == ExpectedOutcome::Refusal
                            && step.expect.status == 400
                            && step.expect.problem_code.as_deref() == Some("request.invalid"),
                    )?;
                    validate_expectation(
                        &step.expect,
                        operation,
                        capture.is_some(),
                        !step.capture_results.is_empty(),
                    )?;
                    let capture_result_entities = validate_capture_results(
                        &step.request,
                        action,
                        grant,
                        &step.capture_results,
                    )?;
                    (
                        None,
                        Some(action.id.clone()),
                        FixtureRoute::Action(route),
                        profile,
                        BTreeSet::new(),
                        step.request,
                        step.expect,
                        capture_result_entities,
                    )
                } else {
                    let entity_id = step.entity.clone();
                    let entity = registry
                        .entities()
                        .get(&entity_id)
.ok_or_else(|| unknown_record_type(registry))?;
                    let request = internalize_entity_action(&step.request, registry, entity)?;
                    let profile = entity
                        .access_profiles
                        .get(&step.access_profile)
                        .ok_or_else(|| {
                            refused_access_profile(
                                registry,
                                &step.access_profile,
                                &format!("Record type `{entity_id}`"),
                                entity.access_profiles.keys(),
                            )
                        })?;
                    if let ActionSource::ReadPath { path, .. } = &request {
                        if !profile.read_paths.iter().any(|grant| grant.path == *path) {
                            return Err(refuse(
                                "breg.journeys.read-path-not-granted",
                                "/request/path",
                                format!(
                                    "access profile `{}` does not grant this read path on Record type `{entity_id}`; it grants: {}",
                                    profile.id,
                                    names(profile.read_paths.iter().map(|grant| &grant.path))
                                ),
                                "Name a granted read path, or grant this one to the access profile.",
                            ));
                        }
                    } else if !profile.operations.contains(&operation) {
                        return Err(refuse(
                            "breg.journeys.operation-not-granted",
                            "/request/type",
                            format!(
                                "access profile `{}` does not grant `{}` on Record type `{entity_id}`; it grants: {}",
                                profile.id,
                                crate::compiler::operation_id(operation),
                                names(
                                    profile
                                        .operations
                                        .iter()
                                        .map(|operation| crate::compiler::operation_id(*operation))
                                )
                            ),
                            "Use an access profile that grants the operation, or add the operation to this profile's permission on the Record type.",
                        ));
                    }
                    let expected_route_id = request.route_id(&entity_id);
                    let route = registry
                        .routes()
                        .routes
                        .iter()
                        .find(|route| {
                            route.entity_id == entity_id
                                && route.id == expected_route_id
                                && route.operation == operation
                                && route.method == operation_method(operation)
                                && route.access_profiles.contains(&step.access_profile)
                        })
                        .cloned()
                        .ok_or(FixtureError::LogicalReferenceRefused)?;
                    validate_claims(&step.claims, profile, step.expect.outcome)?;
                    validate_action_fields(
                        &request,
                        &step.request,
                        registry,
                        entity,
                        profile,
                        step.expect.outcome,
                    )?;
                    let response_entity = match &request {
                        ActionSource::ReadPath { path, .. } => entity
                            .read_paths
                            .get(path)
                            .and_then(|read_path| registry.entities().get(&read_path.to))
                            .ok_or(FixtureError::LogicalReferenceRefused)?,
                        _ => entity,
                    };
                    let expect = internalize_expectation(&step.expect, response_entity)?;
                    validate_collection_member_references(
                        &expect,
                        operation,
                        &response_entity.id,
                        &capture_sources,
                    )?;
                    let response_readable_field_ids = match &request {
                        ActionSource::ReadPath { path, .. } => profile
                            .read_paths
                            .iter()
                            .find(|grant| grant.path == *path)
                            .map(|grant| grant.readable_fields.clone())
                            .ok_or(FixtureError::LogicalReferenceRefused)?,
                        _ => profile.readable_fields.clone(),
                    };
                    let expected_response_fields = match &request {
                        ActionSource::Query { select, .. }
                        | ActionSource::ReadPath { select, .. }
                            if !select.is_empty() =>
                        {
                            select.iter().cloned().collect()
                        }
                        _ => response_readable_field_ids.clone(),
                    };
                    validate_expectation(
                        &expect,
                        operation,
                        capture.is_some(),
                        !step.capture_results.is_empty(),
                    )?;
                    validate_expected_fields(
                        &step.expect,
                        response_entity,
                        &expected_response_fields,
                        &step.id,
                        &step.access_profile,
                    )?;
                    let capture_result_entities = BTreeMap::new();
                    let response_readable_fields =
                        externalize_field_set(response_entity, &expected_response_fields)?;
                    let action = externalize_action(&request, registry, entity)?;
                    let expect = externalize_expectation(&expect, response_entity)?;
                    (
                        Some(entity_id),
                        None,
                        FixtureRoute::Entity(route),
                        profile.clone(),
                        response_readable_fields,
                        action,
                        expect,
                        capture_result_entities,
                    )
                };
                if let Some(identifier) = capture.as_deref() {
                    capture_sources.insert(
                        identifier.to_owned(),
                        CaptureSource {
                            proposal_action: None,
                            entity: entity_id.clone(),
                            has_etag: !matches!(
                                action,
                                ActionSource::TargetConditions { .. } | ActionSource::Invoke { .. }
                            ),
                            condition_map: matches!(action, ActionSource::TargetConditions { .. }),
                        },
                    );
                }
                for (identifier, entity) in capture_result_entities {
                    capture_sources.insert(
                        identifier.to_owned(),
                        CaptureSource {
                            proposal_action: None,
                            entity: Some(entity),
                            has_etag: false,
                            condition_map: false,
                        },
                    );
                }
                let problem_bindings = compile_problem_bindings(
                    &expect,
                    &action,
                    entity_id.as_deref(),
                    action_id.as_deref(),
                    &profile.readable_fields,
                    &step.access_profile,
                    registry,
                )?;
                let hierarchy_move = hierarchy_move_record_types(
                    &action,
                    entity_id.as_deref(),
                    action_id.as_deref(),
                    &step.access_profile,
                    registry,
                );
                Ok(ValidatedStep {
                    id: step.id,
                    actor: step.actor,
                    entity: entity_id,
                    action_id,
                    access_profile: step.access_profile,
                    claims: step.claims,
                    route,
                    profile: profile.clone(),
                    response_readable_fields,
                    action,
                    expect,
                    problem_bindings,
                    capture,
                    capture_results: step.capture_results,
                    hierarchy_move,
                })
            })()
            .map_err(step_failure)?;
            steps.push(validated_step);
        }
        journeys.push(ValidatedJourney {
            id: journey.id,
            steps,
        });
    }
    Ok(ValidatedFixtureJourneys {
        registry_revision: registry.revision().to_owned(),
        file_sha256: sha256(bytes),
        file_bytes: bytes.to_vec(),
        journeys,
    })
}

fn validate_action_references(
    action: &ActionSource,
    captures: &BTreeMap<String, CaptureSource>,
    step_entity: Option<&str>,
) -> Result<(), FixtureError> {
    let (record, etag) = match action {
        ActionSource::Get { record_capture } | ActionSource::ReadPath { record_capture, .. } => {
            (Some(record_capture), None)
        }
        ActionSource::Patch {
            record_capture,
            etag_capture,
            ..
        } => (Some(record_capture), Some(etag_capture)),
        ActionSource::Import { .. }
        | ActionSource::Create { .. }
        | ActionSource::List { .. }
        | ActionSource::Query { .. }
        | ActionSource::Lookup { .. }
        | ActionSource::Batch { .. }
        | ActionSource::TargetConditions { .. }
        | ActionSource::Invoke { .. }
        | ActionSource::Proposal { .. } => (None, None),
    };
    for (pointer, identifier) in [
        ("/request/recordCapture", record),
        ("/request/etagCapture", etag),
    ] {
        let Some(identifier) = identifier else {
            continue;
        };
        let step_entity = step_entity.ok_or_else(refused_record_request)?;
        let source = captures
            .get(identifier)
            .ok_or_else(|| unknown_capture(pointer, captures))?;
        if source.entity.as_deref() != Some(step_entity) {
            return Err(refused_record_capture(pointer, step_entity, captures));
        }
    }
    if let Some(source) = etag.and_then(|identifier| captures.get(identifier)) {
        if !source.has_etag {
            return Err(refuse(
                "breg.journeys.capture-without-etag",
                "/request/etagCapture",
                "this capture holds no ETag: a result captured by `captureResults` holds only the Record's identifier",
                "Add a `get` step on the Record with its own `capture`, and name that capture in `etagCapture`.",
            ));
        }
    }
    let mut value_record_refs = Vec::new();
    collect_action_value_record_refs(action, &mut value_record_refs)?;
    for (pointer, identifier) in value_record_refs {
        if !captures.contains_key(identifier) {
            return Err(unknown_capture(
                &format!("{pointer}/recordCapture"),
                captures,
            ));
        }
    }
    if let ActionSource::Invoke { preconditions, .. } = action {
        for (name, condition) in preconditions {
            let Some(reference) = condition.condition_capture.as_deref() else {
                continue;
            };
            if !captures
                .get(reference)
                .is_some_and(|source| source.condition_map)
            {
                return Err(refuse(
                    "breg.journeys.condition-capture",
                    format!(
                        "{}/conditionCapture",
                        member("/request/preconditions", name)
                    ),
                    format!(
                        "this is not the capture of an earlier `target-conditions` step of this journey; those captures are: {}",
                        names(
                            captures
                                .iter()
                                .filter(|(_, source)| source.condition_map)
                                .map(|(capture, _)| capture)
                        )
                    ),
                    "Add a `target-conditions` step with a `capture` before this step, and name that capture in `conditionCapture`.",
                ));
            }
        }
    }
    Ok(())
}

/// Register the capture a step declares. Capture aliases share one namespace
/// in a journey.
fn declare_capture(
    identifier: &str,
    pointer: String,
    capture_ids: &mut BTreeSet<String>,
) -> Result<(), FixtureError> {
    if !valid_stable_id(identifier) {
        return Err(refuse(
            "breg.journeys.capture-id-invalid",
            pointer,
            "the capture name is not a stable identifier: it starts with a lower-case letter and holds only lower-case letters, digits, and hyphens",
            "Rename the capture with lower-case letters, digits, and hyphens.",
        ));
    }
    if !capture_ids.insert(identifier.to_owned()) {
        return Err(refuse(
            "breg.journeys.capture-duplicate",
            pointer,
            "this journey already declares a capture with this name, in `capture` or `captureResults`",
            "Give each capture of the journey its own name.",
        ));
    }
    Ok(())
}

fn unknown_capture(pointer: &str, captures: &BTreeMap<String, CaptureSource>) -> FixtureError {
    refuse(
        "breg.journeys.capture-unknown",
        pointer,
        format!(
            "no earlier step of this journey declares this capture; the earlier captures are: {}",
            names(captures.keys())
        ),
        "Name an earlier capture, or add `capture` to the earlier step whose result this step uses.",
    )
}

fn refused_record_capture(
    pointer: &str,
    record_type: &str,
    captures: &BTreeMap<String, CaptureSource>,
) -> FixtureError {
    refuse(
        "breg.journeys.capture-record-type",
        pointer,
        format!(
            "this capture does not hold a `{record_type}` Record; the earlier captures that do are: {}",
            names(
                captures
                    .iter()
                    .filter(|(_, source)| source.entity.as_deref() == Some(record_type))
                    .map(|(capture, _)| capture)
            )
        ),
        format!("Name the capture of a `{record_type}` Record."),
    )
}

/// The sample tests stay behind when an author replaces the sample project.
const REWRITE_THE_SAMPLE: &str = "If this comes from the sample `bregctl init` wrote, rewrite the sample for your own Record types and Actions: `tests/journeys.yaml`, `dev-journeys.yaml` and `examples/`.";

fn unknown_record_type(registry: &CompiledRegistry) -> FixtureError {
    refuse(
        "breg.journeys.record-type-unknown",
        "/recordType",
        format!(
            "the project declares no Record type with this id; it declares: {}",
            names(registry.entities().keys())
        ),
        format!("Name one of the declared Record types in `recordType`. {REWRITE_THE_SAMPLE}"),
    )
}

fn unknown_action(registry: &CompiledRegistry) -> FixtureError {
    refuse(
        "breg.journeys.action-unknown",
        "/action",
        format!(
            "the project declares no Action with this id; it declares: {}",
            names(registry.actions().actions.iter().map(|action| &action.id))
        ),
        format!("Name one of the declared Actions in `action`. {REWRITE_THE_SAMPLE}"),
    )
}

/// Refuse an access profile that holds no permission on `target`, and say
/// whether the project declares the profile at all.
fn refused_access_profile<'a>(
    registry: &CompiledRegistry,
    access_profile: &str,
    target: &str,
    granted: impl IntoIterator<Item = &'a String>,
) -> FixtureError {
    let declared = registry
        .entities()
        .values()
        .any(|entity| entity.access_profiles.contains_key(access_profile))
        || registry.actions().actions.iter().any(|action| {
            action
                .permissions
                .iter()
                .any(|grant| grant.profile_id == access_profile)
                || matches!(
                    &action.execution,
                    crate::model::CompiledActionExecution::Proposal { proposal }
                        if proposal
                            .permissions
                            .iter()
                            .any(|grant| grant.profile_id == access_profile)
                )
        });
    let granted = names(granted.into_iter().collect::<BTreeSet<_>>());
    if declared {
        refuse(
            "breg.journeys.access-profile-not-granted",
            "/accessProfile",
            format!("access profile `{access_profile}` has no permission for this request on {target}; these access profiles have one: {granted}"),
            "Name an access profile that has the permission, or add the permission to this one.",
        )
    } else {
        refuse(
            "breg.journeys.access-profile-unknown",
            "/accessProfile",
            format!("no access profile with this id has a permission in the project; these access profiles have one for this request on {target}: {granted}"),
            "Name one of these access profiles in `accessProfile`.",
        )
    }
}

/// Collect each `{recordCapture: ...}` marker of a request body with the
/// pointer of the value that holds it.
fn collect_action_value_record_refs<'a>(
    action: &'a ActionSource,
    references: &mut Vec<(String, &'a str)>,
) -> Result<(), FixtureError> {
    match action {
        ActionSource::Proposal { input, .. }
        | ActionSource::TargetConditions { input }
        | ActionSource::Invoke { input, .. } => {
            collect_map_value_record_refs("/request/input", input, references)
        }
        ActionSource::Import { items } => {
            for (index, item) in items.iter().enumerate() {
                collect_map_value_record_refs(
                    &format!("/request/items/{index}"),
                    item,
                    references,
                )?;
            }
            Ok(())
        }
        ActionSource::Create { data } => {
            collect_map_value_record_refs("/request/data", data, references)
        }
        ActionSource::Lookup { values, .. } => {
            collect_map_value_record_refs("/request/values", values, references)
        }
        ActionSource::Patch { changes, .. } => {
            for (index, change) in changes.iter().enumerate() {
                collect_value_record_refs(
                    &format!("/request/changes/{index}/value"),
                    &change.value,
                    references,
                )?;
            }
            Ok(())
        }
        ActionSource::Batch { items } => {
            for (index, item) in items.iter().enumerate() {
                let BatchItemSource::Create { data } = item;
                collect_map_value_record_refs(
                    &format!("/request/items/{index}/data"),
                    data,
                    references,
                )?;
            }
            Ok(())
        }
        ActionSource::Get { .. }
        | ActionSource::List { .. }
        | ActionSource::Query { .. }
        | ActionSource::ReadPath { .. } => Ok(()),
    }
}

fn collect_map_value_record_refs<'a>(
    pointer: &str,
    values: &'a Map<String, Value>,
    references: &mut Vec<(String, &'a str)>,
) -> Result<(), FixtureError> {
    for (key, value) in values {
        collect_value_record_refs(&member(pointer, key), value, references)?;
    }
    Ok(())
}

fn collect_value_record_refs<'a>(
    pointer: &str,
    value: &'a Value,
    references: &mut Vec<(String, &'a str)>,
) -> Result<(), FixtureError> {
    const WRITE_THE_MARKER: &str =
        "Write a captured Record as `{recordCapture: <capture>}`, with no other member.";
    match value {
        Value::Object(object) => {
            if object.len() == 1 && object.contains_key("recordRef") {
                return Err(refuse(
                    "breg.journeys.record-ref-retired",
                    pointer,
                    "the request data writes the retired `{recordRef: ...}` marker; write a captured record as `{recordCapture: <capture>}`",
                    WRITE_THE_MARKER,
                ));
            }
            if let Some(record_capture) = object.get("recordCapture") {
                let (1, Some(record_capture)) = (object.len(), record_capture.as_str()) else {
                    return Err(refuse(
                        "breg.journeys.record-capture-marker",
                        pointer,
                        "a value that holds `recordCapture` names one capture as text and holds no other member",
                        WRITE_THE_MARKER,
                    ));
                };
                references.push((pointer.to_owned(), record_capture));
                Ok(())
            } else {
                collect_map_value_record_refs(pointer, object, references)
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                collect_value_record_refs(&format!("{pointer}/{index}"), item, references)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_claims(
    claims: &ClaimsSource,
    profile: &AccessProfileSource,
    outcome: ExpectedOutcome,
) -> Result<(), FixtureError> {
    let profile_id = profile.id.as_str();
    if claims
        .principal
        .as_deref()
        .is_none_or(|value| value.is_empty() || value.len() > MAX_BINDING_BYTES)
    {
        return Err(refuse(
            "breg.journeys.claims-principal",
            "/claims/principal",
            format!("the claims name no principal, or one over {MAX_BINDING_BYTES} bytes"),
            "Set `claims.principal` to the caller's value of the token claim the access profile names in `principalClaim`.",
        ));
    }
    // Exact bearer binding includes every authored scope. For the profile
    // comparison, set aside only OIDC scopes the profile does not require.
    if let Some(index) = claims.scopes.iter().position(|scope| {
        !profile.required_scopes.contains(scope)
            && !registry_platform_oidc::OPENID_CONNECT_SCOPES.contains(&scope.as_str())
    }) {
        return Err(refuse(
            "breg.journeys.claims-scope-unexpected",
            format!("/claims/scopes/{index}"),
            format!(
                "access profile `{profile_id}` does not require this scope; its requiredScopes are: {}",
                names(profile.required_scopes.iter())
            ),
            "Remove the scope from `claims.scopes`, or name the access profile that requires it.",
        ));
    }
    if claims.actor_kind != profile.actor_kind {
        let (message, action) = match profile.actor_kind {
            Some(kind) => (
                format!(
                    "access profile `{profile_id}` requires actorKind `{}`",
                    actor_kind_name(kind)
                ),
                format!("Set `claims.actorKind` to `{}`.", actor_kind_name(kind)),
            ),
            None => (
                format!(
                    "access profile `{profile_id}` declares no actorKind, so the claims name none"
                ),
                "Remove `claims.actorKind`.".to_owned(),
            ),
        };
        return Err(refuse(
            "breg.journeys.claims-actor-kind",
            "/claims/actorKind",
            message,
            action,
        ));
    }
    let is_agent = profile.actor_kind == Some(crate::contract::ActorKindSource::Agent);
    if claims
        .requester_client
        .as_ref()
        .is_some_and(|client| !profile.requester_clients.contains(client))
        || is_agent && claims.requester_client.is_none()
    {
        return Err(refuse(
            "breg.journeys.claims-requester-client",
            "/claims/requesterClient",
            format!(
                "the claims name no client that access profile `{profile_id}` admits; its requesterClients are: {}",
                names(profile.requester_clients.iter())
            ),
            if profile.requester_clients.is_empty() {
                "Remove `claims.requesterClient`."
            } else {
                "Set `claims.requesterClient` to one of these clients."
            },
        ));
    }
    // A delegated token acts for its principal; like
    // `authorize_profile_claims`, only a profile written for agents admits
    // one.
    if claims.actor_subject.is_some() != is_agent {
        let (message, action) = if is_agent {
            (
                format!("access profile `{profile_id}` admits agents, so the claims name the agent that acts for the principal"),
                "Set `claims.actorSubject` to the agent's subject.",
            )
        } else {
            (
                format!("access profile `{profile_id}` does not admit agents, so the claims name no acting agent"),
                "Remove `claims.actorSubject`, or name an access profile with `actorKind: agent`.",
            )
        };
        return Err(refuse(
            "breg.journeys.claims-actor-subject",
            "/claims/actorSubject",
            message,
            action,
        ));
    }
    // The reserved consent claims come from the verified client's recipient
    // set, never from a token, so a journey neither supplies nor needs them.
    let boundary_claims = profile
        .row_boundaries
        .iter()
        .filter_map(crate::contract::RowBoundarySource::claim)
        .filter(|name| !crate::consent::is_reserved_claim(name))
        .collect::<BTreeSet<_>>();
    // An undeclared claim name is the author's own text, so the refusal
    // points at the mapping and lists what the profile reads.
    if claims
        .direct_claims
        .keys()
        .any(|name| !boundary_claims.contains(name.as_str()))
    {
        return Err(refuse(
            "breg.journeys.claims-direct-unexpected",
            "/claims/directClaims",
            format!(
                "the claims hold a direct claim that no row boundary of access profile `{profile_id}` reads; its row boundaries read: {}",
                names(&boundary_claims)
            ),
            "Remove each other claim from `claims.directClaims`.",
        ));
    }
    if let Some((name, _)) = claims
        .direct_claims
        .iter()
        .find(|(_, value)| value.verified_value().is_err())
    {
        return Err(refuse(
            "breg.journeys.claims-direct-value",
            member("/claims/directClaims", name),
            format!("a direct claim is one text value or a list of 1 to 64 distinct text values, each without control characters and of 1 to {MAX_BINDING_BYTES} bytes"),
            "Write the claim as one short text value, or as a list of distinct ones.",
        ));
    }
    if claims.purpose.as_deref().is_some_and(|purpose| {
        purpose.len() > MAX_BINDING_BYTES || !profile.required_purposes.contains(purpose)
    }) {
        return Err(refuse(
            "breg.journeys.claims-purpose",
            "/claims/purpose",
            format!(
                "access profile `{profile_id}` does not accept this purpose; its requiredPurposes are: {}",
                names(profile.required_purposes.iter())
            ),
            if profile.required_purposes.is_empty() {
                "Remove `claims.purpose`."
            } else {
                "Set `claims.purpose` to one of these purposes."
            },
        ));
    }
    if outcome == ExpectedOutcome::Success {
        let missing_scopes = profile
            .required_scopes
            .iter()
            .filter(|scope| !claims.scopes.contains(scope))
            .collect::<Vec<_>>();
        if !missing_scopes.is_empty() {
            return Err(refuse(
                "breg.journeys.claims-scope-missing",
                "/claims/scopes",
                format!(
                    "a step that expects success holds every scope access profile `{profile_id}` requires; missing: {}",
                    names(missing_scopes)
                ),
                "Add the missing scopes to `claims.scopes`.",
            ));
        }
        if !profile.required_purposes.is_empty() && claims.purpose.is_none() {
            return Err(refuse(
                "breg.journeys.claims-purpose",
                "/claims/purpose",
                format!(
                    "a step that expects success names a purpose access profile `{profile_id}` requires; its requiredPurposes are: {}",
                    names(profile.required_purposes.iter())
                ),
                "Set `claims.purpose` to one of these purposes.",
            ));
        }
        let missing_claims = boundary_claims
            .iter()
            .filter(|name| !claims.direct_claims.contains_key(**name))
            .collect::<Vec<_>>();
        if !missing_claims.is_empty() {
            return Err(refuse(
                "breg.journeys.claims-direct-missing",
                "/claims/directClaims",
                format!(
                    "a step that expects success holds every claim the row boundaries of access profile `{profile_id}` read; missing: {}",
                    names(missing_claims)
                ),
                "Add each missing claim to `claims.directClaims`, with the value the caller's token carries.",
            ));
        }
    }
    Ok(())
}

fn actor_kind_name(kind: crate::contract::ActorKindSource) -> &'static str {
    match kind {
        crate::contract::ActorKindSource::Human => "human",
        crate::contract::ActorKindSource::Agent => "agent",
        crate::contract::ActorKindSource::Service => "service",
    }
}

fn immediate_action_route_kind(action: &ActionSource) -> Result<ActionRouteKind, FixtureError> {
    match action {
        ActionSource::Invoke { .. } => Ok(ActionRouteKind::Invoke),
        ActionSource::TargetConditions { .. } => Ok(ActionRouteKind::TargetConditions),
        _ => Err(refused_record_request()),
    }
}

fn refused_record_request() -> FixtureError {
    refuse(
        "breg.journeys.request-target",
        "/request/type",
        "the step names an Action, and this request type works on the Records of a Record type",
        "Replace `action` with `recordType`, or use request type `invoke`, `target-conditions` or `proposal`.",
    )
}

/// The route an `invoke` or `target-conditions` request takes, for a profile
/// that may take it.
fn immediate_action_route(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    kind: ActionRouteKind,
    access_profile: &str,
) -> Result<CompiledActionRoute, FixtureError> {
    if action.execution.is_proposal() {
        return Err(refuse(
            "breg.journeys.action-execution",
            "/request/type",
            format!(
                "Action `{}` runs as a Proposal, so it is not invoked",
                action.id
            ),
            "Use request type `proposal`, starting with `transition: start`.",
        ));
    }
    let route_of = |kind| {
        registry.actions().routes.iter().find(|route| {
            route.action_id == action.id
                && route.kind == kind
                && route.operation == Operation::Invoke
                && route.method == HttpMethod::Post
        })
    };
    let route = route_of(kind);
    if route.is_none() && route_of(ActionRouteKind::Invoke).is_some() {
        return Err(refuse(
            "breg.journeys.target-conditions-unused",
            "/request/type",
            format!(
                "Action `{}` requires no precondition, so it answers no `target-conditions` request",
                action.id
            ),
            "Remove this step, and send the `invoke` request without `preconditions`.",
        ));
    }
    // An Action that only a timer runs grants no profile, so it has no route.
    route
        .filter(|route| {
            route
                .access_profiles
                .iter()
                .any(|profile| profile == access_profile)
        })
        .cloned()
        .ok_or_else(|| {
            refused_access_profile(
                registry,
                access_profile,
                &format!("Action `{}`", action.id),
                route.into_iter().flat_map(|route| &route.access_profiles),
            )
        })
}

/// A compiled action permission that names no principal claim is refused: a
/// fixture never stands in for a caller the registry could not identify.
fn action_profile_from_grant(
    grant: &CompiledActionPermission,
) -> Result<AccessProfileSource, FixtureError> {
    let principal_claim = grant
        .principal_claim
        .clone()
        .ok_or(FixtureError::AuthorityWideningRefused)?;
    Ok(AccessProfileSource {
        id: grant.profile_id.clone(),
        acting_for: grant.acting_for.clone(),
        display: Default::default(),
        default: grant.default,
        actor_kind: grant.actor_kind,
        requester_clients: grant.requester_clients.clone().into(),
        task_grant: None,
        principal_claim,
        required_scopes: grant.required_scopes.clone().into(),
        required_purposes: grant.required_purposes.clone().into(),
        operations: grant.operations.clone().into(),
        readable_fields: Default::default(),
        readable_fields_ceiling: None,
        readable_attachments: Default::default(),
        writable_fields: Default::default(),
        filterable_fields: Default::default(),
        required_filters: Vec::new(),
        sortable_fields: Default::default(),
        spatial_queries: None,
        row_boundaries: grant
            .targets
            .iter()
            .flat_map(|target| target.row_boundaries.iter().cloned())
            .collect(),
        membership_boundaries: Vec::new(),
        require_consent: Vec::new(),
        lookups: Vec::new(),
        read_paths: Vec::new(),
        allow_count: false,
        revision_access: false,
        provenance_fields: Vec::new(),
        allow_data_export: false,
        require_access_reason: false,
    })
}

fn validate_immediate_action_fields(
    request: &ActionSource,
    action: &CompiledAction,
    captures: &BTreeMap<String, CaptureSource>,
    expects_invalid_request: bool,
) -> Result<(), FixtureError> {
    match request {
        ActionSource::TargetConditions { input } => {
            let required = condition_input_api_names(action);
            validate_action_input_map(input, action, captures, Some(&required), false)?;
            if input.keys().collect::<BTreeSet<_>>() != required.iter().collect::<BTreeSet<_>>() {
                return Err(FixtureError::LogicalReferenceRefused);
            }
        }
        ActionSource::Invoke {
            input,
            preconditions,
            idempotency_key,
        } => {
            validate_action_input_map(input, action, captures, None, expects_invalid_request)?;
            let condition_inputs = condition_input_api_names(action);
            for (name, condition) in preconditions {
                let pointer = member("/request/preconditions", name);
                if !condition_inputs.contains(name) {
                    return Err(refuse_key(
                        "breg.journeys.precondition-unknown",
                        pointer,
                        format!(
                            "Action `{}` takes no precondition with this name; it takes one for each of these inputs: {}",
                            action.id,
                            names(&condition_inputs)
                        ),
                        "Name one of these inputs, or remove the precondition.",
                    ));
                }
                if condition.if_match.is_some() == condition.condition_capture.is_some() {
                    return Err(refuse(
                        "breg.journeys.precondition-form",
                        pointer,
                        "a precondition holds either `conditionCapture` or `ifMatch`, and this one holds both or neither",
                        "Keep `conditionCapture`, naming the capture of an earlier `target-conditions` step.",
                    ));
                }
                if let Some(tag) = condition.if_match.as_deref() {
                    validate_action_if_match(&format!("{pointer}/ifMatch"), tag)?;
                }
            }
            if let Some(name) = condition_inputs
                .iter()
                .find(|name| !expects_invalid_request && !preconditions.contains_key(name.as_str()))
            {
                return Err(refuse(
                    "breg.journeys.precondition-missing",
                    member("/request/preconditions", name),
                    format!(
                        "Action `{}` requires a precondition for input `{name}`, and the request holds none",
                        action.id
                    ),
                    format!("Add a `target-conditions` step with a `capture` before this step, and name that capture in `preconditions.{name}.conditionCapture`."),
                ));
            }
            if let Some(key) = idempotency_key {
                validate_idempotency_key_source(key)?;
            }
        }
        _ => return Err(FixtureError::LogicalReferenceRefused),
    }
    Ok(())
}

fn validate_action_input_map(
    input: &Map<String, Value>,
    action: &CompiledAction,
    captures: &BTreeMap<String, CaptureSource>,
    accepted_names: Option<&BTreeSet<String>>,
    expects_invalid_request: bool,
) -> Result<(), FixtureError> {
    let inputs_by_api_name = action
        .inputs
        .iter()
        .map(|input| (input.api_name.as_str(), input))
        .collect::<BTreeMap<_, _>>();
    let condition_inputs = condition_input_api_names(action);
    for (name, value) in input {
        let pointer = member("/request/input", name);
        let declared = inputs_by_api_name.get(name.as_str()).ok_or_else(|| {
            refuse_key(
                "breg.journeys.input-unknown",
                pointer.as_str(),
                format!(
                    "Action `{}` declares no input with this name; its inputs are: {}",
                    action.id,
                    names(inputs_by_api_name.keys())
                ),
                "Name one of the declared inputs, or remove this one.",
            )
        })?;
        if let Some(accepted) = accepted_names.filter(|accepted| !accepted.contains(name)) {
            return Err(refuse_key(
                "breg.journeys.input-not-condition",
                pointer,
                format!(
                    "a `target-conditions` request on Action `{}` takes only the inputs its preconditions name: {}",
                    action.id,
                    names(accepted)
                ),
                "Remove this input here, and send it with the `invoke` request.",
            ));
        }
        let admitted_invalid_scalar = expects_invalid_request
            && !value.is_object()
            && !value.is_array()
            && !matches!(
                declared.field_type,
                crate::contract::FieldTypeSource::Reference { .. }
            );
        let valid = if value.is_null() {
            action.handler.is_some() && !declared.required && !condition_inputs.contains(name)
        } else {
            fixture_action_input_value_is_valid(value, declared, captures, action.handler.is_some())
        };
        if !admitted_invalid_scalar && !valid {
            // Only an `invoke` request with a scalar here may expect BReg's own
            // refusal of the value.
            let refusal_expectable = accepted_names.is_none()
                && !action.execution.is_proposal()
                && !value.is_object()
                && !value.is_array();
            return Err(refused_input_value(
                pointer,
                value,
                declared,
                captures,
                refusal_expectable,
            ));
        }
    }
    for declared in &action.inputs {
        if !expects_invalid_request
            && !action.execution.is_proposal()
            && (declared.required || condition_inputs.contains(&declared.api_name))
            && accepted_names.is_none_or(|accepted| accepted.contains(&declared.api_name))
            && !input.contains_key(&declared.api_name)
        {
            return Err(refuse(
                "breg.journeys.input-missing",
                member("/request/input", &declared.api_name),
                format!(
                    "the request does not send required input `{}` for Action `{}`",
                    declared.api_name, action.id
                ),
                "Add the input to the step's request, or make the Action input optional.",
            ));
        }
    }
    if canonical_size(&Value::Object(input.clone()))? > MAX_BODY_BYTES {
        return Err(request_too_large(MAX_BODY_BYTES));
    }
    Ok(())
}

fn refused_input_value(
    pointer: String,
    value: &Value,
    declared: &crate::model::CompiledActionInput,
    captures: &BTreeMap<String, CaptureSource>,
    refusal_expectable: bool,
) -> FixtureError {
    const CODE: &str = "breg.journeys.input-value";
    if value.is_null() {
        return refuse(
            CODE,
            pointer,
            "this input does not accept null",
            "Write a value, or remove the input when the Action does not require it.",
        );
    }
    if let crate::contract::FieldTypeSource::Reference { target, .. } = &declared.field_type {
        return refused_input_reference(pointer, target, captures);
    }
    refuse(
        CODE,
        pointer,
        "the value does not fit the type and bounds the Action declares for this input",
        if refusal_expectable {
            "Write a value the input's declaration accepts, or expect the refusal with `status: 400` and `problemCode: request.invalid`."
        } else {
            "Write a value the input's declaration accepts."
        },
    )
}

fn refused_input_reference(
    pointer: String,
    target: &str,
    captures: &BTreeMap<String, CaptureSource>,
) -> FixtureError {
    refuse(
        "breg.journeys.input-value",
        pointer,
        format!(
            "this input takes a reference to a `{target}` Record; the earlier captures that hold one are: {}",
            names(
                captures
                    .iter()
                    .filter(|(_, source)| source.entity.as_deref() == Some(target))
                    .map(|(capture, _)| capture)
            )
        ),
        format!("Write `{{recordCapture: <capture>}}` with the capture of a `{target}` Record."),
    )
}

fn request_too_large(maximum: usize) -> FixtureError {
    refuse(
        "breg.journeys.request-too-large",
        "/request",
        format!("the request body is larger than {maximum} bytes"),
        "Send less in this step.",
    )
}

fn fixture_action_input_value_is_valid(
    value: &Value,
    declared: &crate::model::CompiledActionInput,
    captures: &BTreeMap<String, CaptureSource>,
    is_handler_input: bool,
) -> bool {
    if let crate::contract::FieldTypeSource::Reference { target, .. } = &declared.field_type {
        if let Some(reference) = value.as_object().and_then(|object| {
            (object.len() == 1)
                .then(|| object.get("recordCapture"))
                .flatten()
                .and_then(Value::as_str)
        }) {
            return captures
                .get(reference)
                .is_some_and(|source| source.entity.as_deref() == Some(target.as_str()));
        }
    }
    if is_handler_input {
        crate::action_handler::validate_input_value(value, &declared.field_type).is_ok()
    } else {
        validate_field_value(FieldValue::Json(value), &declared.field_type)
    }
}

/// The condition inputs the Action's own HTTP contract requires, so a journey
/// sends exactly the preconditions a caller would. A current-revision Action
/// requires none.
fn condition_input_api_names(action: &CompiledAction) -> BTreeSet<String> {
    let logical_ids = crate::plan::condition_inputs(action);
    action
        .inputs
        .iter()
        .filter(|input| logical_ids.contains(input.id.as_str()))
        .map(|input| input.api_name.clone())
        .collect()
}

fn validate_capture_results(
    request: &ActionSource,
    action: &CompiledAction,
    grant: &CompiledActionPermission,
    capture_results: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, FixtureError> {
    let mut captures = BTreeMap::new();
    if capture_results.is_empty() {
        return Ok(captures);
    }
    if !matches!(request, ActionSource::Invoke { .. }) {
        return Err(refused_capture_results());
    }
    for (effect, capture) in capture_results {
        if !grant.results.contains(effect) {
            return Err(refuse_key(
                "breg.journeys.result-not-granted",
                member("/captureResults", effect),
                format!(
                    "access profile `{}` receives no result with this name from Action `{}`; it receives: {}",
                    grant.profile_id,
                    action.id,
                    names(&grant.results)
                ),
                "Capture one of these results, or add this one to `results` in the access profile's permission.",
            ));
        }
        let target_entity_id = action
            .effects
            .iter()
            .find(|compiled| compiled.id == *effect)
            .map(|compiled| compiled.target.entity_id.clone())
            .ok_or(FixtureError::LogicalReferenceRefused)?;
        captures.insert(capture.clone(), target_entity_id);
    }
    Ok(captures)
}

fn refused_capture_results() -> FixtureError {
    refuse(
        "breg.journeys.capture-results",
        "/captureResults",
        "only a successful `invoke` request, or a successful `get` or `apply` transition of a Proposal, returns results to capture",
        "Remove `captureResults`, or move it to the step that returns the results.",
    )
}

fn validate_action_if_match(pointer: &str, value: &str) -> Result<(), FixtureError> {
    if value.len() > 7
        && value.len() <= MAX_BINDING_BYTES
        && value.starts_with("\"breg-")
        && value.ends_with('"')
    {
        Ok(())
    } else {
        Err(refuse(
            "breg.journeys.precondition-if-match",
            pointer,
            "`ifMatch` is not a BReg ETag, which starts with `\"breg-` and ends with `\"`, quotation marks included",
            "Replace `ifMatch` with `conditionCapture`, naming the capture of an earlier `target-conditions` step.",
        ))
    }
}

fn validate_idempotency_key_source(value: &str) -> Result<(), FixtureError> {
    if valid_stable_id(value) {
        Ok(())
    } else {
        Err(refuse(
            "breg.journeys.idempotency-key-invalid",
            "/request/idempotencyKey",
            format!("the idempotency key starts with a lower-case letter and holds only lower-case letters, digits, and hyphens, in at most {MAX_IDENTIFIER_BYTES} bytes"),
            "Write the key in that form, or remove it: the test then derives one from the step.",
        ))
    }
}

fn validate_action_fields(
    action: &ActionSource,
    authored: &ActionSource,
    registry: &CompiledRegistry,
    entity: &crate::model::CompiledEntity,
    profile: &AccessProfileSource,
    outcome: ExpectedOutcome,
) -> Result<(), FixtureError> {
    match (action, authored) {
        (ActionSource::Import { .. }, ActionSource::Import { items }) => {
            if items.is_empty() || items.len() > MAX_TOTAL_STEPS {
                return Err(refused_item_count(items.len(), MAX_TOTAL_STEPS));
            }
            for (index, item) in items.iter().enumerate() {
                validate_written_data(&format!("/request/items/{index}"), item, entity, profile)?;
            }
            Ok(())
        }
        (ActionSource::Create { .. }, ActionSource::Create { data }) => {
            validate_written_data("/request/data", data, entity, profile)
        }
        (ActionSource::Get { .. } | ActionSource::List { .. }, _) => Ok(()),
        (ActionSource::Query { .. } | ActionSource::ReadPath { .. }, _) => {
            validate_structured_query(registry, entity, profile, authored, outcome)
        }
        (ActionSource::Lookup { selector, values }, _) => {
            validate_lookup(selector, values, entity, profile)
        }
        (
            ActionSource::Patch { changes, .. },
            ActionSource::Patch {
                changes: written, ..
            },
        ) => {
            if changes.is_empty() {
                return Err(refuse(
                    "breg.journeys.request-empty",
                    "/request/changes",
                    "the request changes no field",
                    "Add at least one change, each with `field` and `value`.",
                ));
            }
            let mut fields = BTreeSet::new();
            for (index, (change, written)) in changes.iter().zip(written).enumerate() {
                let pointer = format!("/request/changes/{index}/field");
                if !fields.insert(change.field.as_str()) {
                    return Err(duplicate_field(pointer));
                }
                validate_written_field(pointer, &written.field, &change.field, entity, profile)?;
            }
            let document = Value::Array(
                changes
                    .iter()
                    .map(|change| {
                        json!({"op":"replace","path":format!("/data/{}", change.field),"value":change.value})
                    })
                    .collect(),
            );
            if canonical_size(&document)? > MAX_BODY_BYTES {
                return Err(request_too_large(MAX_BODY_BYTES));
            }
            Ok(())
        }
        (ActionSource::Batch { items }, ActionSource::Batch { items: written }) => {
            let batch = entity
                .batch
                .as_ref()
                .ok_or(FixtureError::LogicalReferenceRefused)?;
            let maximum_items = usize::from(batch.maximum_items);
            if items.is_empty() || items.len() > maximum_items {
                return Err(refused_item_count(items.len(), maximum_items));
            }
            for (index, item) in written.iter().enumerate() {
                let BatchItemSource::Create { data } = item;
                validate_written_data(
                    &format!("/request/items/{index}/data"),
                    data,
                    entity,
                    profile,
                )?;
            }
            let maximum_bytes = usize::try_from(batch.maximum_bytes)
                .map_or(MAX_BODY_BYTES, |bytes| bytes.min(MAX_BODY_BYTES));
            if canonical_size(&batch_body(items))? > maximum_bytes {
                return Err(request_too_large(maximum_bytes));
            }
            Ok(())
        }
        _ => Err(FixtureError::LogicalReferenceRefused),
    }
}

fn refused_item_count(items: usize, maximum: usize) -> FixtureError {
    refuse(
        "breg.journeys.item-count",
        "/request/items",
        format!("the request holds {items} items; this one takes from 1 to {maximum}"),
        "Split the items over several steps, or write at least one.",
    )
}

/// Validate the body of a request that creates a Record. `internalize_data`
/// has resolved every name in it.
fn validate_written_data(
    pointer: &str,
    data: &Map<String, Value>,
    entity: &crate::model::CompiledEntity,
    profile: &AccessProfileSource,
) -> Result<(), FixtureError> {
    if data.is_empty() {
        return Err(refuse(
            "breg.journeys.request-empty",
            pointer,
            "the request body declares no field",
            "Write the fields of the Record to create.",
        ));
    }
    for name in data.keys() {
        let field = source_field_id(entity, name).ok_or(FixtureError::LogicalReferenceRefused)?;
        let pointer = member(pointer, name);
        // Name the row boundary before the general refusal: dropping a boundary
        // field from writableFields is the one way a create becomes impossible
        // rather than merely undeclared.
        if entity.fields.contains_key(&field)
            && !profile.writable_fields.contains(&field)
            && profile
                .row_boundaries
                .iter()
                .any(|boundary| boundary.field == field)
        {
            return Err(refuse_key(
                "breg.journeys.boundary-field-not-writable",
                pointer,
                "a create names a row boundary field this profile cannot write; the row policy pins that field to the caller's claim on insert, so keep it in writableFields",
                format!(
                    "Add the field to `writableFields` in the permission of access profile `{}`.",
                    profile.id
                ),
            ));
        }
        validate_written_field(pointer, name, &field, entity, profile)?;
    }
    if canonical_size(&Value::Object(data.clone()))? > MAX_BODY_BYTES {
        return Err(request_too_large(MAX_BODY_BYTES));
    }
    Ok(())
}

fn validate_written_field(
    pointer: String,
    name: &str,
    field: &str,
    entity: &crate::model::CompiledEntity,
    profile: &AccessProfileSource,
) -> Result<(), FixtureError> {
    const CODE: &str = "breg.journeys.field-not-writable";
    if !entity.fields.contains_key(field) {
        return Err(refuse(
            CODE,
            pointer,
            format!("BReg sets field `{name}` itself, so no request writes it"),
            "Remove the field from the request.",
        ));
    }
    if !profile.writable_fields.contains(field) {
        return Err(refuse(
            CODE,
            pointer,
            format!(
                "access profile `{}` cannot write field `{name}`; its writableFields on Record type `{}` are: {}",
                profile.id,
                entity.id,
                names(profile.writable_fields.iter())
            ),
            "Remove the field from the request, or add it to the access profile's writableFields. If the step only shows that this write is refused, remove the step: this check already shows it.",
        ));
    }
    Ok(())
}

fn validate_lookup(
    selector: &str,
    values: &Map<String, Value>,
    entity: &crate::model::CompiledEntity,
    profile: &AccessProfileSource,
) -> Result<(), FixtureError> {
    let selector_profile = entity.selector_profiles.get(selector).ok_or_else(|| {
        refuse(
            "breg.journeys.lookup-unknown",
            "/request/selector",
            format!(
                "Record type `{}` declares no lookup with this id; its lookups are: {}",
                entity.id,
                names(entity.selector_profiles.keys())
            ),
            "Name one of the declared lookups in `selector`.",
        )
    })?;
    let lookup = profile
        .lookups
        .iter()
        .find(|lookup| lookup.selector == *selector)
        .ok_or_else(|| {
            refuse(
                "breg.journeys.lookup-not-granted",
                "/request/selector",
                format!(
                    "access profile `{}` does not grant lookup `{selector}`; it grants: {}",
                    profile.id,
                    names(profile.lookups.iter().map(|lookup| &lookup.selector))
                ),
                "Name a granted lookup, or add this one to `lookups` in the access profile's permission.",
            )
        })?;
    match lookup.value_origin {
        LookupValueOrigin::Request => {
            let exact = selector_profile.fields.iter().collect::<BTreeSet<_>>();
            if values.keys().collect::<BTreeSet<_>>() != exact {
                return Err(refuse(
                    "breg.journeys.lookup-values",
                    "/request/values",
                    format!(
                        "lookup `{selector}` takes exactly one value for each of its fields: {}",
                        names(exact)
                    ),
                    "Write a value for each of these fields, and no other.",
                ));
            }
        }
        LookupValueOrigin::VerifiedClaim => {
            if !values.is_empty() {
                return Err(refuse(
                    "breg.journeys.lookup-values",
                    "/request/values",
                    format!(
                        "access profile `{}` takes the values of lookup `{selector}` from the caller's token, so the request holds none",
                        profile.id
                    ),
                    "Remove `values` from the request.",
                ));
            }
        }
    }
    if canonical_size(&Value::Object(values.clone()))? > MAX_BODY_BYTES {
        return Err(request_too_large(MAX_BODY_BYTES));
    }
    Ok(())
}

/// Validate the members of a `query` or `read-path` request as the author
/// wrote them. `internalize_entity_action` has resolved the read path and
/// every selected name.
fn validate_structured_query(
    registry: &CompiledRegistry,
    entity: &crate::model::CompiledEntity,
    profile: &AccessProfileSource,
    authored: &ActionSource,
    outcome: ExpectedOutcome,
) -> Result<(), FixtureError> {
    let (path, select, top, count, bbox) = match authored {
        ActionSource::Query {
            select,
            top,
            count,
            bbox,
        } => (None, select, *top, *count, bbox.as_ref()),
        ActionSource::ReadPath {
            path,
            select,
            top,
            count,
            ..
        } => (Some(path.as_str()), select, *top, *count, None),
        _ => return Err(FixtureError::LogicalReferenceRefused),
    };
    if top.is_some_and(|top| top == 0 || top > 100) {
        // The reader bounds `top` before this.
        return Err(FixtureError::LogicalReferenceRefused);
    }
    let parsed_bbox = bbox.map(parse_fixture_bbox).transpose()?;
    let (source, readable, allow_count) = match path {
        Some(path) => {
            let grant = profile
                .read_paths
                .iter()
                .find(|grant| grant.path == path)
                .ok_or(FixtureError::LogicalReferenceRefused)?;
            let target = entity
                .read_paths
                .get(path)
                .and_then(|read_path| registry.entities().get(&read_path.to))
                .ok_or(FixtureError::LogicalReferenceRefused)?;
            (target, &grant.readable_fields, grant.allow_count)
        }
        None => (entity, &profile.readable_fields, profile.allow_count),
    };
    if count && !allow_count {
        return Err(refuse(
            "breg.journeys.count-not-granted",
            "/request/count",
            format!(
                "access profile `{}` does not allow a count on this request",
                profile.id
            ),
            "Remove `count`, or set `allowCount: true` in the access profile's permission.",
        ));
    }
    for (index, name) in select.iter().enumerate() {
        let field = source_field_id(source, name).ok_or(FixtureError::LogicalReferenceRefused)?;
        let always_readable = path.is_none() && matches!(field.as_str(), "id" | "revision");
        let granted = readable.contains(&field) && compiled_field_exists(source, &field);
        if !always_readable && !granted {
            return Err(refuse(
                "breg.journeys.field-not-readable",
                format!("/request/select/{index}"),
                format!(
                    "access profile `{}` cannot read field `{name}` here; the fields it reads are: {}",
                    profile.id,
                    names(readable.iter())
                ),
                "Remove the field from `select`, or add it to the access profile's readableFields.",
            ));
        }
    }
    if let Some(bbox) = parsed_bbox.as_ref() {
        validate_query_bbox(registry, entity, profile, bbox, outcome)?;
    }
    Ok(())
}

fn parse_fixture_bbox(source: &BboxSource) -> Result<crate::query::BboxClause, FixtureError> {
    let value = source.query_value();
    let parsed = crate::query::parse_read_query([("bbox", value.as_str())]).map_err(|_| {
        refuse(
            "breg.journeys.bbox-invalid",
            "/request/bbox",
            "the bounding box is not four decimal coordinates, with longitudes from -180 to 180, latitudes from -90 to 90, west no greater than east and south no greater than north",
            "Write each member as quoted decimal degrees within these ranges.",
        )
    })?;
    let crate::query::ParsedReadQueryMode::Query(options) = parsed.mode else {
        return Err(FixtureError::LogicalReferenceRefused);
    };
    options.bbox.ok_or(FixtureError::LogicalReferenceRefused)
}

fn validate_query_bbox(
    registry: &CompiledRegistry,
    entity: &crate::model::CompiledEntity,
    profile: &AccessProfileSource,
    bbox: &crate::query::BboxClause,
    outcome: ExpectedOutcome,
) -> Result<(), FixtureError> {
    let operation = compiled_query_operation(registry, &entity.id, &profile.id)?;
    let Some(capability) = operation
        .spatial
        .as_ref()
        .and_then(|spatial| spatial.bbox.as_ref())
    else {
        return if outcome == ExpectedOutcome::Refusal {
            Ok(())
        } else {
            Err(refuse(
                "breg.journeys.bbox-not-granted",
                "/request/bbox",
                format!(
                    "access profile `{}` grants no bounding box query on Record type `{}`",
                    profile.id, entity.id
                ),
                "Remove `bbox`, or name an access profile whose permission declares `spatialQueries.bbox`.",
            ))
        };
    };
    if operation.kind != CompiledQueryKind::List
        || operation.read_path.is_some()
        || !profile.readable_fields.contains(&capability.geometry_field)
        || entity
            .geojson
            .as_ref()
            .is_none_or(|geojson| geojson.geometry_field != capability.geometry_field)
    {
        return Err(FixtureError::LogicalReferenceRefused);
    }
    let maximum_longitude_span = capability
        .maximum_longitude_span_degrees
        .as_f64()
        .filter(|value| value.is_finite() && *value > 0.0 && *value <= 360.0)
        .ok_or(FixtureError::LogicalReferenceRefused)?;
    let maximum_latitude_span = capability
        .maximum_latitude_span_degrees
        .as_f64()
        .filter(|value| value.is_finite() && *value > 0.0 && *value <= 180.0)
        .ok_or(FixtureError::LogicalReferenceRefused)?;
    if bbox
        .longitude_span()
        .map_err(|_| FixtureError::LogicalReferenceRefused)?
        > maximum_longitude_span
        || bbox
            .latitude_span()
            .map_err(|_| FixtureError::LogicalReferenceRefused)?
            > maximum_latitude_span
    {
        return if outcome == ExpectedOutcome::Refusal {
            Ok(())
        } else {
            Err(refuse(
                "breg.journeys.bbox-too-wide",
                "/request/bbox",
                format!(
                    "the bounding box is wider than access profile `{}` allows: longitude spans at most {maximum_longitude_span} and latitude at most {maximum_latitude_span}, in degrees",
                    profile.id
                ),
                "Narrow the bounding box, or expect the refusal.",
            ))
        };
    }
    Ok(())
}

fn compiled_query_operation<'a>(
    registry: &'a CompiledRegistry,
    entity_id: &str,
    profile_id: &str,
) -> Result<&'a CompiledQueryOperation, FixtureError> {
    registry
        .queries()
        .operations
        .iter()
        .find(|operation| {
            operation.entity_id == entity_id
                && operation.profile_id == profile_id
                && operation.kind == CompiledQueryKind::List
                && operation.read_path.is_none()
        })
        .ok_or(FixtureError::LogicalReferenceRefused)
}

fn compiled_field_exists(entity: &crate::model::CompiledEntity, field: &str) -> bool {
    entity.fields.contains_key(field) || entity.derived_fields.contains_key(field)
}

/// The field id a name in a journeys document stands for: the id itself or
/// the field's API name.
fn source_field_id(entity: &crate::model::CompiledEntity, field_name: &str) -> Option<String> {
    if field_name == "id" || field_name == "revision" || compiled_field_exists(entity, field_name) {
        return Some(field_name.to_owned());
    }
    entity
        .stored_fields
        .iter()
        .map(|field| &field.logical)
        .chain(entity.derived_fields.values().map(|field| &field.logical))
        .find(|field| field.api_name == field_name)
        .map(|field| field.id.clone())
}

fn unknown_field(pointer: String, entity: &crate::model::CompiledEntity) -> FixtureError {
    refuse_key(
        "breg.journeys.field-unknown",
        pointer,
        format!(
            "Record type `{}` declares no field with this name; its fields are: {}",
            entity.id,
            names(
                entity
                    .stored_fields
                    .iter()
                    .map(|field| &field.logical)
                    .chain(entity.derived_fields.values().map(|field| &field.logical))
                    .map(|field| &field.api_name)
            )
        ),
        "Name one of the declared fields, or remove this one.",
    )
}

fn duplicate_field(pointer: String) -> FixtureError {
    refuse(
        "breg.journeys.field-duplicate",
        pointer,
        "this names a field the same list or mapping already names; a field's id and its API name are the same field",
        "Name each field once.",
    )
}

fn internalize_field_set(
    pointer: &str,
    entity: &crate::model::CompiledEntity,
    fields: &[String],
) -> Result<UniqueList<String>, FixtureError> {
    let mut normalized = BTreeSet::new();
    for (index, field) in fields.iter().enumerate() {
        let pointer = format!("{pointer}/{index}");
        let Some(field) = source_field_id(entity, field) else {
            return Err(unknown_field(pointer, entity));
        };
        if !normalized.insert(field) {
            return Err(duplicate_field(pointer));
        }
    }
    selected_fields(normalized)
}

fn internalize_data(
    pointer: &str,
    entity: &crate::model::CompiledEntity,
    data: &Map<String, Value>,
) -> Result<Map<String, Value>, FixtureError> {
    let mut normalized = Map::new();
    for (name, value) in data {
        let pointer = member(pointer, name);
        let Some(field) = source_field_id(entity, name) else {
            return Err(unknown_field(pointer, entity));
        };
        if normalized.insert(field, value.clone()).is_some() {
            return Err(duplicate_field(pointer));
        }
    }
    Ok(normalized)
}

fn internalize_entity_action(
    action: &ActionSource,
    registry: &CompiledRegistry,
    entity: &crate::model::CompiledEntity,
) -> Result<ActionSource, FixtureError> {
    Ok(match action {
        ActionSource::Import { items } => ActionSource::Import {
            items: items
                .iter()
                .enumerate()
                .map(|(index, data)| {
                    internalize_data(&format!("/request/items/{index}"), entity, data)
                })
                .collect::<Result<Vec<_>, FixtureError>>()?,
        },
        ActionSource::Create { data } => ActionSource::Create {
            data: internalize_data("/request/data", entity, data)?,
        },
        ActionSource::Get { record_capture } => ActionSource::Get {
            record_capture: record_capture.clone(),
        },
        ActionSource::List { .. } => ActionSource::List {},
        ActionSource::Query {
            select,
            top,
            count,
            bbox,
        } => ActionSource::Query {
            select: internalize_field_set("/request/select", entity, select)?,
            top: *top,
            count: *count,
            bbox: bbox.clone(),
        },
        ActionSource::Lookup { selector, values } => ActionSource::Lookup {
            selector: selector.clone(),
            values: internalize_data("/request/values", entity, values)?,
        },
        ActionSource::ReadPath {
            path,
            record_capture,
            select,
            top,
            count,
        } => {
            let target = entity
                .read_paths
                .get(path)
                .and_then(|read_path| registry.entities().get(&read_path.to))
                .ok_or_else(|| {
                    refuse(
                        "breg.journeys.read-path-unknown",
                        "/request/path",
                        format!(
                            "Record type `{}` declares no read path with this id; its read paths are: {}",
                            entity.id,
                            names(entity.read_paths.keys())
                        ),
                        "Name one of the declared read paths in `path`; it is not an HTTP path.",
                    )
                })?;
            ActionSource::ReadPath {
                path: path.clone(),
                record_capture: record_capture.clone(),
                select: internalize_field_set("/request/select", target, select)?,
                top: *top,
                count: *count,
            }
        }
        ActionSource::Patch {
            record_capture,
            etag_capture,
            changes,
        } => ActionSource::Patch {
            record_capture: record_capture.clone(),
            etag_capture: etag_capture.clone(),
            changes: changes
                .iter()
                .enumerate()
                .map(|(index, change)| {
                    source_field_id(entity, &change.field)
                        .map(|field| FieldChangeSource {
                            field,
                            value: change.value.clone(),
                        })
                        .ok_or_else(|| {
                            unknown_field(format!("/request/changes/{index}/field"), entity)
                        })
                })
                .collect::<Result<Vec<_>, FixtureError>>()?,
        },
        ActionSource::Batch { items } => ActionSource::Batch {
            items: items
                .iter()
                .enumerate()
                .map(|(index, BatchItemSource::Create { data })| {
                    internalize_data(&format!("/request/items/{index}/data"), entity, data)
                        .map(|data| BatchItemSource::Create { data })
                })
                .collect::<Result<Vec<_>, FixtureError>>()?,
        },
        ActionSource::TargetConditions { .. }
        | ActionSource::Invoke { .. }
        | ActionSource::Proposal { .. } => {
            return Err(refuse(
                "breg.journeys.request-target",
                "/request/type",
                "the step names a Record type, and this request type runs an Action",
                "Replace `recordType` with `action`, or use a request type for Records, such as `create`, `get` or `list`.",
            ));
        }
    })
}

fn internalize_expectation(
    expectation: &ExpectationSource,
    response_entity: &crate::model::CompiledEntity,
) -> Result<ExpectationSource, FixtureError> {
    Ok(ExpectationSource {
        outcome: expectation.outcome,
        status: expectation.status,
        fields: internalize_data("/expect/fields", response_entity, &expectation.fields)?,
        count: expectation.count,
        members: expectation
            .members
            .as_ref()
            .map(|members| {
                members
                    .iter()
                    .map(|(capture, expected)| {
                        Ok((
                            capture.clone(),
                            CollectionMemberExpectationSource {
                                fields: internalize_data(
                                    &format!("{}/fields", member("/expect/members", capture)),
                                    response_entity,
                                    &expected.fields,
                                )?,
                            },
                        ))
                    })
                    .collect::<Result<BTreeMap<_, _>, FixtureError>>()
            })
            .transpose()?,
        problem_code: expectation.problem_code.clone(),
        refusal_code: expectation.refusal_code.clone(),
        entity_id: expectation.entity_id.clone(),
        field_id: expectation.field_id.clone(),
    })
}

fn field_api_name<'a>(entity: &'a crate::model::CompiledEntity, field_id: &str) -> Option<&'a str> {
    if field_id == "id" {
        return Some("id");
    }
    if field_id == "revision" {
        return Some("revision");
    }
    entity
        .stored_fields
        .iter()
        .map(|field| &field.logical)
        .chain(entity.derived_fields.values().map(|field| &field.logical))
        .find(|field| field.id == field_id)
        .map(|field| field.api_name.as_str())
}

fn externalize_field_set<'a>(
    entity: &crate::model::CompiledEntity,
    fields: impl IntoIterator<Item = &'a String>,
) -> Result<BTreeSet<String>, FixtureError> {
    fields
        .into_iter()
        .map(|field| {
            field_api_name(entity, field)
                .map(str::to_owned)
                .ok_or(FixtureError::LogicalReferenceRefused)
        })
        .collect()
}

/// A selection as an ordered list of distinct fields.
fn selected_fields(fields: BTreeSet<String>) -> Result<UniqueList<String>, FixtureError> {
    UniqueList::new(fields.into_iter().collect()).map_err(|_| FixtureError::LogicalReferenceRefused)
}

fn externalize_data(
    entity: &crate::model::CompiledEntity,
    data: &Map<String, Value>,
) -> Result<Map<String, Value>, FixtureError> {
    data.iter()
        .map(|(field, value)| {
            field_api_name(entity, field)
                .map(|api_name| (api_name.to_owned(), value.clone()))
                .ok_or(FixtureError::LogicalReferenceRefused)
        })
        .collect()
}

fn externalize_action(
    action: &ActionSource,
    registry: &CompiledRegistry,
    entity: &crate::model::CompiledEntity,
) -> Result<ActionSource, FixtureError> {
    Ok(match action {
        ActionSource::Import { items } => ActionSource::Import {
            items: items
                .iter()
                .map(|data| externalize_data(entity, data))
                .collect::<Result<Vec<_>, FixtureError>>()?,
        },
        ActionSource::Create { data } => ActionSource::Create {
            data: externalize_data(entity, data)?,
        },
        ActionSource::Get { record_capture } => ActionSource::Get {
            record_capture: record_capture.clone(),
        },
        ActionSource::List { .. } => ActionSource::List {},
        ActionSource::Query {
            select,
            top,
            count,
            bbox,
        } => ActionSource::Query {
            select: selected_fields(externalize_field_set(entity, select.iter())?)?,
            top: *top,
            count: *count,
            bbox: bbox.clone(),
        },
        ActionSource::Lookup { selector, values } => ActionSource::Lookup {
            selector: selector.clone(),
            values: externalize_data(entity, values)?,
        },
        ActionSource::ReadPath {
            path,
            record_capture,
            select,
            top,
            count,
        } => {
            let target = entity
                .read_paths
                .get(path)
                .and_then(|read_path| registry.entities().get(&read_path.to))
                .ok_or(FixtureError::LogicalReferenceRefused)?;
            ActionSource::ReadPath {
                path: path.clone(),
                record_capture: record_capture.clone(),
                select: selected_fields(externalize_field_set(target, select.iter())?)?,
                top: *top,
                count: *count,
            }
        }
        ActionSource::Patch {
            record_capture,
            etag_capture,
            changes,
        } => ActionSource::Patch {
            record_capture: record_capture.clone(),
            etag_capture: etag_capture.clone(),
            changes: changes
                .iter()
                .map(|change| {
                    Ok(FieldChangeSource {
                        field: field_api_name(entity, &change.field)
                            .ok_or(FixtureError::LogicalReferenceRefused)?
                            .to_owned(),
                        value: change.value.clone(),
                    })
                })
                .collect::<Result<Vec<_>, FixtureError>>()?,
        },
        ActionSource::Batch { items } => ActionSource::Batch {
            items: items
                .iter()
                .map(|item| match item {
                    BatchItemSource::Create { data } => {
                        externalize_data(entity, data).map(|data| BatchItemSource::Create { data })
                    }
                })
                .collect::<Result<Vec<_>, FixtureError>>()?,
        },
        ActionSource::Proposal { .. } => action.clone(),
        ActionSource::TargetConditions { input } => ActionSource::TargetConditions {
            input: input.clone(),
        },
        ActionSource::Invoke {
            input,
            preconditions,
            idempotency_key,
        } => ActionSource::Invoke {
            input: input.clone(),
            preconditions: preconditions.clone(),
            idempotency_key: idempotency_key.clone(),
        },
    })
}

fn externalize_expectation(
    expectation: &ExpectationSource,
    response_entity: &crate::model::CompiledEntity,
) -> Result<ExpectationSource, FixtureError> {
    Ok(ExpectationSource {
        outcome: expectation.outcome,
        status: expectation.status,
        fields: externalize_data(response_entity, &expectation.fields)?,
        count: expectation.count,
        members: expectation
            .members
            .as_ref()
            .map(|members| {
                members
                    .iter()
                    .map(|(capture, member)| {
                        Ok((
                            capture.clone(),
                            CollectionMemberExpectationSource {
                                fields: externalize_data(response_entity, &member.fields)?,
                            },
                        ))
                    })
                    .collect::<Result<BTreeMap<_, _>, FixtureError>>()
            })
            .transpose()?,
        problem_code: expectation.problem_code.clone(),
        refusal_code: expectation.refusal_code.clone(),
        entity_id: expectation.entity_id.clone(),
        field_id: expectation.field_id.clone(),
    })
}

/// Every status and problem code a refusal may expect, for the refusal that
/// lists them.
const REFUSAL_PAIRS: [(u16, &str); 23] = [
    (400, "access-profile.ambiguous"),
    (400, "query.invalid"),
    (400, "request.invalid"),
    (403, ProblemCode::WriteOutsideBoundary.code()),
    (403, "profile.not-authorized"),
    (404, "lookup.unresolved"),
    (404, "resource.not-found"),
    (409, "hierarchy.cycle"),
    (409, "hierarchy.move-too-large"),
    (409, "hierarchy.too-deep"),
    (409, "idempotency.key-reused"),
    (409, "mutation.conflict"),
    (409, "mutation.proposal-required"),
    (412, "action.guard-failed"),
    (412, "precondition.failed"),
    (415, "unsupported.media-type"),
    (422, "action.refused"),
    (422, "field.rule-failed"),
    (428, "precondition.required"),
    (500, "action.handler-failed"),
    (503, "action.evidence-failed"),
    (503, "service.unavailable"),
    (503, "source.unavailable"),
];

/// Refuse an expectation member that this request or outcome does not take.
fn refused_expectation_member(pointer: &'static str, reason: &str) -> FixtureError {
    refuse_key(
        "breg.journeys.expectation-member",
        pointer,
        reason,
        format!("Remove `{}`.", pointer[1..].replace('/', ".")),
    )
}

fn validate_expectation(
    expectation: &ExpectationSource,
    operation: Operation,
    captures: bool,
    captures_results: bool,
) -> Result<(), FixtureError> {
    if captures_results && operation != Operation::Invoke {
        return Err(refused_capture_results());
    }
    let declared_refusal = expectation.problem_code.as_deref() == Some("action.refused");
    if declared_refusal != expectation.refusal_code.is_some() {
        // `validate_refusal_pair` read the pair before this.
        return Err(FixtureError::JourneyShapeRefused);
    }
    if declared_refusal && operation != Operation::Invoke {
        return Err(refuse(
            "breg.journeys.expectation-problem",
            "/expect/problemCode",
            "only an Action answers `action.refused`, and this request works on the Records of a Record type",
            "Expect the problem code BReg answers to this request.",
        ));
    }
    if expectation.entity_id.is_some() != expectation.field_id.is_some()
        || (expectation.entity_id.is_some()
            && (expectation.status != 422
                || expectation.problem_code.as_deref() != Some("field.rule-failed")))
    {
        return Err(refuse(
            "breg.journeys.expectation-conflict-field",
            if expectation.entity_id.is_some() {
                "/expect/recordType"
            } else {
                "/expect/fieldId"
            },
            "`expect.recordType` and `expect.fieldId` together name the field whose pattern refused the write, and only with `status: 422` and `problemCode: field.rule-failed`",
            "Write both beside that status and problem code, or remove both.",
        ));
    }
    if operation == Operation::Invoke {
        const REASON: &str = "a response to an Action holds no Record data to compare; capture a Record it wrote with `captureResults`, and read it in a later `get` step";
        if !expectation.fields.is_empty() {
            return Err(refused_expectation_member("/expect/fields", REASON));
        }
        if expectation.count.is_some() {
            return Err(refused_expectation_member("/expect/count", REASON));
        }
        if expectation.members.is_some() {
            return Err(refused_expectation_member("/expect/members", REASON));
        }
    }
    let mut bodies = expectation
        .members
        .iter()
        .flat_map(BTreeMap::values)
        .map(|member| &member.fields)
        .chain([&expectation.fields]);
    if bodies.any(|fields| {
        canonical_size(&Value::Object(fields.clone()))
            .map_or(true, |size| size > MAX_RESPONSE_BYTES)
    }) {
        return Err(refuse(
            "breg.journeys.expectation-too-large",
            "/expect",
            format!("the expected fields are larger than {MAX_RESPONSE_BYTES} bytes"),
            "Expect fewer fields.",
        ));
    }
    match expectation.outcome {
        ExpectedOutcome::Success => validate_success_expectation(expectation, operation, captures),
        ExpectedOutcome::Refusal => {
            validate_refusal_expectation(expectation, captures, captures_results)
        }
    }
}

fn validate_success_expectation(
    expectation: &ExpectationSource,
    operation: Operation,
    captures: bool,
) -> Result<(), FixtureError> {
    let expected = match operation {
        Operation::Create => 201,
        Operation::Get
        | Operation::List
        | Operation::Lookup
        | Operation::Patch
        | Operation::Batch
        | Operation::Invoke
        | Operation::Import
        | Operation::Snapshot => 200,
        _ => return Err(FixtureError::LogicalReferenceRefused),
    };
    if expectation.status != expected {
        return Err(refuse(
            "breg.journeys.expectation-status",
            "/expect/status",
            format!("BReg answers {expected} when this request succeeds"),
            format!("Set `expect.status` to {expected}, or `expect.outcome` to `refusal` when the step expects one."),
        ));
    }
    if expectation.problem_code.is_some() {
        return Err(refused_expectation_member(
            "/expect/problemCode",
            "a step that expects success receives no problem",
        ));
    }
    let many = matches!(
        operation,
        Operation::Import | Operation::List | Operation::Batch
    );
    if many && !expectation.fields.is_empty() {
        return Err(refused_expectation_member(
            "/expect/fields",
            "this request answers no single Record to compare; for a list, `expect.members` compares the fields of each Record an earlier step captured",
        ));
    }
    if many && captures {
        return Err(refuse(
            "breg.journeys.capture-unavailable",
            "/capture",
            "this request answers no single Record to capture",
            "Remove `capture`, and capture the Record in the step that creates or reads it.",
        ));
    }
    match operation {
        Operation::List => {
            if expectation.count.is_none() && expectation.members.is_none() {
                return Err(refuse(
                    "breg.journeys.expectation-count",
                    "/expect",
                    "a step that lists Records states the number of Records it expects, or the Records",
                    "Add `expect.count`, or `expect.members` keyed by the captures of the Records it lists.",
                ));
            }
            if let (Some(count), Some(members)) = (expectation.count, &expectation.members) {
                if count != members.len() {
                    return Err(refuse(
                        "breg.journeys.expectation-count",
                        "/expect/count",
                        format!(
                            "`expect.count` differs from the number of Records `expect.members` names, {}",
                            members.len()
                        ),
                        "Make the two agree, or remove `expect.count`.",
                    ));
                }
            }
        }
        Operation::Batch => {
            if expectation.count.is_none() {
                return Err(refuse(
                    "breg.journeys.expectation-count",
                    "/expect",
                    "a batch step states the number of results it expects",
                    "Add `expect.count` with the number of items in the request.",
                ));
            }
        }
        _ => {
            if expectation.count.is_some() {
                return Err(refused_expectation_member(
                    "/expect/count",
                    "only a request that lists Records or writes a batch answers several",
                ));
            }
        }
    }
    if operation != Operation::List && expectation.members.is_some() {
        return Err(refused_expectation_member(
            "/expect/members",
            "only a request that lists Records answers members",
        ));
    }
    Ok(())
}

fn validate_refusal_expectation(
    expectation: &ExpectationSource,
    captures: bool,
    captures_results: bool,
) -> Result<(), FixtureError> {
    const REASON: &str = "a refused request answers a problem and no data";
    if !expectation.fields.is_empty() {
        return Err(refused_expectation_member("/expect/fields", REASON));
    }
    if expectation.count.is_some() {
        return Err(refused_expectation_member("/expect/count", REASON));
    }
    if expectation.members.is_some() {
        return Err(refused_expectation_member("/expect/members", REASON));
    }
    if captures {
        return Err(refused_expectation_member("/capture", REASON));
    }
    if captures_results {
        return Err(refused_expectation_member("/captureResults", REASON));
    }
    if problem_contract(expectation.status, expectation.problem_code.as_deref()).is_some() {
        return Ok(());
    }
    let with_status = REFUSAL_PAIRS
        .iter()
        .filter(|(status, _)| *status == expectation.status)
        .map(|(_, code)| *code)
        .collect::<Vec<_>>();
    Err(if with_status.is_empty() {
        refuse(
            "breg.journeys.expectation-problem",
            "/expect/status",
            format!(
                "BReg answers no refusal a journey can expect with this status; the statuses are: {}",
                names(
                    REFUSAL_PAIRS
                        .iter()
                        .map(|(status, _)| status.to_string())
                        .collect::<BTreeSet<_>>()
                )
            ),
            "Set `expect.status` to the status BReg answers, and `expect.problemCode` to its problem code.",
        )
    } else {
        refuse(
            "breg.journeys.expectation-problem",
            "/expect/problemCode",
            format!(
                "a refusal with this status names one of these problem codes: {}",
                names(with_status)
            ),
            "Set `expect.problemCode` to one of them, or correct `expect.status`.",
        )
    })
}

/// Hold the fields a step expects to those its response may carry.
/// `internalize_expectation` has resolved every name.
fn validate_expected_fields(
    authored: &ExpectationSource,
    entity: &crate::model::CompiledEntity,
    readable_fields: &BTreeSet<String>,
    step_id: &str,
    access_profile: &str,
) -> Result<(), FixtureError> {
    let bodies = std::iter::once(("/expect/fields".to_owned(), &authored.fields)).chain(
        authored
            .members
            .iter()
            .flatten()
            .map(|(capture, expected)| {
                (
                    format!("{}/fields", member("/expect/members", capture)),
                    &expected.fields,
                )
            }),
    );
    for (pointer, fields) in bodies {
        for name in fields.keys() {
            let field =
                source_field_id(entity, name).ok_or(FixtureError::LogicalReferenceRefused)?;
            if !readable_fields.contains(&field) {
                return Err(refuse_key(
                    "breg.journeys.expected-field-not-readable",
                    member(&pointer, name),
                    format!("step `{step_id}` expects field `{name}`, which the response under access profile `{access_profile}` does not carry; it carries: {}", names(readable_fields)),
                    "Remove the field from the step's expected fields, or add it to the access profile's readableFields and to the request's `select` when it has one.",
                ));
            }
        }
    }
    Ok(())
}

fn validate_refusal_pair(expectation: &ExpectationSource) -> Result<(), FixtureError> {
    if expectation.refusal_code.is_some()
        && expectation.problem_code.as_deref() != Some("action.refused")
    {
        return Err(FixtureError::AuthoringRule {
            code: if expectation.problem_code.is_none() {
                "fixture.expectation.problem-code-required"
            } else {
                "fixture.expectation.problem-code-invalid"
            },
            key: "expect.problemCode",
            message: "expect.refusalCode requires expect.problemCode: action.refused",
        });
    }
    if expectation.problem_code.as_deref() == Some("action.refused")
        && expectation.refusal_code.is_none()
    {
        return Err(FixtureError::AuthoringRule {
            code: "fixture.expectation.refusal-code-required",
            key: "expect.refusalCode",
            message: "expect.problemCode: action.refused requires expect.refusalCode",
        });
    }
    Ok(())
}

fn validate_proposal_expectation_rule(step: &StepSource) -> Result<(), FixtureError> {
    let ActionSource::Proposal { operation, .. } = &step.request else {
        return Ok(());
    };
    if *operation == proposals::ProposalJourneyOperation::Start
        && step.expect.outcome == ExpectedOutcome::Success
        && step.expect.status != 201
    {
        return Err(FixtureError::AuthoringRule {
            code: "fixture.expectation.status-invalid",
            key: "expect.status",
            message: "Proposal Start success requires status: 201",
        });
    }
    Ok(())
}

fn validate_collection_member_references(
    expectation: &ExpectationSource,
    operation: Operation,
    response_entity: &str,
    captures: &BTreeMap<String, CaptureSource>,
) -> Result<(), FixtureError> {
    let Some(members) = &expectation.members else {
        return Ok(());
    };
    if operation != Operation::List {
        return Err(refused_expectation_member(
            "/expect/members",
            "only a request that lists Records answers members",
        ));
    }
    if members.len() > 100 {
        return Err(refuse(
            "breg.journeys.expectation-count",
            "/expect/members",
            "a step expects at most 100 members",
            "Expect fewer members, and make the request list fewer Records.",
        ));
    }
    for record_capture in members.keys() {
        let pointer = member("/expect/members", record_capture);
        let source = captures
            .get(record_capture)
            .ok_or_else(|| unknown_capture(&pointer, captures))?;
        if source.entity.as_deref() != Some(response_entity) {
            return Err(refused_record_capture(&pointer, response_entity, captures));
        }
    }
    Ok(())
}

fn compile_problem_bindings(
    expectation: &ExpectationSource,
    request: &ActionSource,
    entity_id: Option<&str>,
    action_id: Option<&str>,
    readable_fields: &BTreeSet<String>,
    access_profile: &str,
    registry: &CompiledRegistry,
) -> Result<FixtureProblemBindings, FixtureError> {
    let mut bindings = FixtureProblemBindings::default();
    let action = action_id.and_then(|id| {
        registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == id)
    });
    if expectation.problem_code.as_deref() == Some("request.invalid") {
        bindings.record_request_locations = action.is_none();
        if let Some(action) = action {
            bindings
                .request_field_paths
                .extend([String::new(), "/input".to_owned()]);
            let condition_inputs = condition_input_api_names(action);
            for input in &action.inputs {
                let alias = input.api_name.replace('~', "~0").replace('/', "~1");
                bindings
                    .request_field_paths
                    .insert(format!("/input/{alias}"));
                if matches!(request, ActionSource::Invoke { .. }) {
                    bindings
                        .request_field_paths
                        .insert(format!("/preconditions/{alias}"));
                    if condition_inputs.contains(&input.api_name) {
                        bindings
                            .request_field_paths
                            .insert(format!("/preconditions/{alias}/ifMatch"));
                    }
                }
            }
            if matches!(request, ActionSource::Invoke { .. }) {
                bindings
                    .request_field_paths
                    .insert("/preconditions".to_owned());
            }
        }
    }
    if expectation.problem_code.as_deref() == Some("action.guard-failed") {
        if let Some(action) = action {
            bindings.guard_labels = action
                .requires
                .iter()
                .filter_map(|guard| Some((guard.reason.clone()?, guard.label.clone()?)))
                .collect();
        }
    }
    if matches!(
        expectation.problem_code.as_deref(),
        Some("action.refused" | "action.handler-failed" | "action.evidence-failed")
    ) {
        if !matches!(
            request,
            ActionSource::Invoke { .. }
                | ActionSource::Proposal {
                    operation: proposals::ProposalJourneyOperation::Submit,
                    ..
                }
        ) {
            return Err(FixtureError::AuthoringRule {
                code: "fixture.expectation.phase-invalid",
                key: "expect.problemCode",
                message: "planner outcomes require immediate Invoke or Proposal Submit; Start and Edit do not run the plan",
            });
        }
        let action = action.ok_or(FixtureError::LogicalReferenceRefused)?;
        let handler = action.handler.as_ref().ok_or(FixtureError::AuthoringRule {
            code: "fixture.expectation.planner-outcome-unavailable",
            key: "expect.problemCode",
            message: "planner fault and refusal outcomes require an Action with a Function plan",
        })?;
        if let Some(code) = &expectation.refusal_code {
            bindings.refusal_label = Some(
                handler
                    .refusals
                    .get(code)
                    .cloned()
                    .ok_or(FixtureError::AuthoringRule {
                        code: "fixture.expectation.refusal-code-undeclared",
                        key: "expect.refusalCode",
                        message: "expect.refusalCode must name a refusal declared by the selected Action plan",
                    })?,
            );
            bindings.refusal_field_paths = action
                .inputs
                .iter()
                .map(|input| {
                    format!(
                        "/input/{}",
                        input.api_name.replace('~', "~0").replace('/', "~1")
                    )
                })
                .collect();
        }
    }
    if let (Some(expected_entity), Some(expected_field)) =
        (&expectation.entity_id, &expectation.field_id)
    {
        let mut target_entities = BTreeSet::new();
        if let Some(action) = action.filter(|_| matches!(request, ActionSource::Invoke { .. })) {
            target_entities.extend(
                action
                    .effects
                    .iter()
                    .map(|effect| effect.target.entity_id.as_str()),
            );
        }
        if let Some(entity) = entity_id.and_then(|id| registry.entities().get(id)) {
            if matches!(
                request.operation(),
                Operation::Create | Operation::Patch | Operation::Batch
            ) {
                target_entities.insert(entity.id.as_str());
            }
        }
        if !target_entities.contains(expected_entity.as_str()) {
            return Err(refuse(
                "breg.journeys.expectation-conflict-field",
                "/expect/recordType",
                format!(
                    "this request writes no Record type with this id; it writes: {}",
                    names(target_entities)
                ),
                "Name the Record type whose write is refused, or remove `expect.recordType` and `expect.fieldId`.",
            ));
        }
        let (field_id, field_path) = registry
            .entities()
            .get(expected_entity)
            .and_then(|entity| {
                let field = entity
                    .fields
                    .get(expected_field)
                    .filter(|field| field.pattern.is_some())?;
                let api_name = entity.api_field_name(&field.id).unwrap_or(&field.id);
                Some((
                    field.id.clone(),
                    format!(
                        "/{}",
                        registry_platform_yaml::escape_pointer_segment(api_name)
                    ),
                ))
            })
            .ok_or_else(|| {
                refuse(
                    "breg.journeys.expectation-conflict-field",
                    "/expect/fieldId",
                    format!(
                        "Record type `{expected_entity}` declares no field with this id and a `pattern`; the fields with a pattern are: {}",
                        names(
                            registry
                                .entities()
                                .get(expected_entity)
                                .into_iter()
                                .flat_map(|entity| &entity.fields)
                                .filter(|(_, field)| field.pattern.is_some())
                                .map(|(id, _)| id)
                        )
                    ),
                    "Name a field with a pattern, or remove `expect.recordType` and `expect.fieldId`.",
                )
            })?;
        bindings.pattern_field = Some((expected_entity.clone(), field_id, field_path));
    }
    if expectation.problem_code.as_deref() == Some("field.rule-failed")
        && bindings.pattern_field.is_none()
        && matches!(
            request.operation(),
            Operation::Create | Operation::Patch | Operation::Batch
        )
    {
        if let Some(entity) = entity_id.and_then(|id| registry.entities().get(id)) {
            for (constraint_id, constraint) in &entity.constraints {
                let (kind, primary_field, fields) = match constraint {
                    ConstraintSource::Compare { left, right, .. } => {
                        ("compare", left, vec![("left", left), ("right", right)])
                    }
                    ConstraintSource::IntRange { field, .. } => {
                        ("int-range", field, vec![("field", field)])
                    }
                    ConstraintSource::Vocabulary { field, .. } => {
                        ("vocabulary", field, vec![("field", field)])
                    }
                    ConstraintSource::Unique { .. }
                    | ConstraintSource::TemporalNonOverlap { .. } => continue,
                };
                if !fields
                    .iter()
                    .all(|(_, field)| readable_fields.contains(*field))
                {
                    continue;
                }
                bindings.row_local_constraints.insert(
                    (entity.id.clone(), constraint_id.clone()),
                    row_local_constraint_binding(
                        entity,
                        constraint_id,
                        kind,
                        primary_field,
                        &fields,
                    ),
                );
            }
            for field in entity.fields.values() {
                for (kind, expr) in field.field_rules() {
                    if crate::predicate::field_rule_is_readable(readable_fields, &field.id, expr) {
                        bind_field_rule(&mut bindings, entity, field, kind);
                    }
                }
            }
        }
    }
    if expectation.problem_code.as_deref() == Some("field.rule-failed")
        && bindings.pattern_field.is_none()
    {
        for entity in written_entities(request, entity_id, action)
            .into_iter()
            .filter_map(|id| registry.entities().get(id))
        {
            // The runtime names a stored pattern to every caller, so this does
            // not depend on the fields the profile reads.
            for field in entity
                .fields
                .values()
                .filter(|field| field.pattern.is_some())
            {
                bind_field_rule(&mut bindings, entity, field, "pattern");
            }
        }
    }
    if expectation.problem_code.as_deref() == Some("field.rule-failed")
        && matches!(
            request,
            ActionSource::Invoke { .. }
                | ActionSource::Proposal {
                    operation: proposals::ProposalJourneyOperation::Submit,
                    ..
                }
        )
    {
        if let Some(action) = action {
            let discloses_derived = crate::mutation::action_profile_discloses_derived_rules(
                registry,
                action,
                access_profile,
            );
            for input in &action.inputs {
                let path = format!(
                    "/{}",
                    registry_platform_yaml::escape_pointer_segment(&input.api_name)
                );
                for (rule, declared, derived) in [
                    (
                        "required-when",
                        &input.required_when,
                        &input.derived_required_when,
                    ),
                    (
                        "allowed-when",
                        &input.allowed_when,
                        &input.derived_allowed_when,
                    ),
                ] {
                    if declared.is_some() {
                        bindings
                            .action_input_rules
                            .insert((path.clone(), Some(rule)));
                    }
                    if derived.is_some() {
                        bindings
                            .action_input_rules
                            .insert((path.clone(), discloses_derived.then_some(rule)));
                    }
                }
            }
        }
    }
    if expectation.problem_code.as_deref() == Some("field.rule-failed")
        && matches!(
            request,
            ActionSource::Proposal {
                operation: proposals::ProposalJourneyOperation::Submit,
                ..
            }
        )
    {
        if let Some(action) = action {
            bind_candidate_field_rules(&mut bindings, action, access_profile, registry);
        }
    }
    Ok(bindings)
}

/// The Record types PostgreSQL may refuse a write of in this step: a direct
/// write, an immediate Action or a Proposal Apply. Submit writes none.
fn written_entities<'a>(
    request: &ActionSource,
    entity_id: Option<&'a str>,
    action: Option<&'a CompiledAction>,
) -> BTreeSet<&'a str> {
    match request {
        ActionSource::Invoke { .. }
        | ActionSource::Proposal {
            operation: proposals::ProposalJourneyOperation::Apply,
            ..
        } => action
            .into_iter()
            .flat_map(|action| &action.target_uses)
            .filter(|target| matches!(target.operation, Operation::Create | Operation::Patch))
            .map(|target| target.entity_id.as_str())
            .collect(),
        _ if matches!(
            request.operation(),
            Operation::Create | Operation::Patch | Operation::Batch
        ) =>
        {
            entity_id.into_iter().collect()
        }
        _ => BTreeSet::new(),
    }
}

fn row_local_constraint_binding(
    entity: &crate::model::CompiledEntity,
    constraint_id: &str,
    rule: &'static str,
    primary_field: &str,
    fields: &[(&str, &String)],
) -> RowLocalConstraintBinding {
    let api_name = entity
        .api_field_name(primary_field)
        .unwrap_or(primary_field);
    let mut constraint = Map::new();
    constraint.insert("recordType".to_owned(), Value::String(entity.id.clone()));
    constraint.insert(
        "constraintId".to_owned(),
        Value::String(constraint_id.to_owned()),
    );
    for (name, field) in fields {
        constraint.insert((*name).to_owned(), Value::String((*field).clone()));
    }
    RowLocalConstraintBinding {
        field_path: format!(
            "/{}",
            registry_platform_yaml::escape_pointer_segment(api_name)
        ),
        rule,
        constraint,
    }
}

fn bind_field_rule(
    bindings: &mut FixtureProblemBindings,
    entity: &crate::model::CompiledEntity,
    field: &crate::model::CompiledField,
    kind: &'static str,
) {
    let rule_id = crate::predicate::field_rule_id(&field.id, kind);
    let binding =
        row_local_constraint_binding(entity, &rule_id, kind, &field.id, &[("field", &field.id)]);
    bindings
        .row_local_constraints
        .insert((entity.id.clone(), rule_id), binding);
}

/// Bind the answers Proposal Submit gives for a candidate Record that breaks a
/// conditional field rule of its type. As in the runtime's candidate check, a
/// profile that reads every such rule through its own Record grant gets the
/// named constraint. Any other gets at most the path of an input the plan
/// writes to the governed field. So may the first one where the plan changes
/// an existing Record, because the answer then depends on whether its own read
/// returns that Record.
fn bind_candidate_field_rules(
    bindings: &mut FixtureProblemBindings,
    action: &CompiledAction,
    access_profile: &str,
    registry: &CompiledRegistry,
) {
    for effect in &action.effects {
        let Some(entity) = registry.entities().get(&effect.target.entity_id) else {
            continue;
        };
        let reads_every_rule =
            crate::predicate::profile_reads_every_field_rule(entity, access_profile);
        for field in entity.fields.values() {
            for (kind, _) in field.field_rules() {
                if reads_every_rule {
                    bind_field_rule(bindings, entity, field, kind);
                    if effect.operation == Operation::Create {
                        continue;
                    }
                }
                for input in &action.inputs {
                    if plan_writes_input(action, effect, &field.id, &input.id) {
                        bindings.action_input_rules.insert((
                            format!(
                                "/{}",
                                registry_platform_yaml::escape_pointer_segment(&input.api_name)
                            ),
                            None,
                        ));
                    }
                }
            }
        }
    }
}

/// Whether `effect` may write the input to the field as an input reference. A
/// scripted plan does so only for the reference inputs its write slot admits.
fn plan_writes_input(
    action: &CompiledAction,
    effect: &crate::model::CompiledPlanEffect,
    field_id: &str,
    input_id: &str,
) -> bool {
    if let Some(handler) = &action.handler {
        return handler.writes.iter().any(|write| {
            write.id == effect.id
                && write
                    .ceiling
                    .reference_sources
                    .get(field_id)
                    .is_some_and(|sources| sources.inputs.contains(input_id))
        });
    }
    effect.mutations.iter().any(|mutation| {
        matches!(
            mutation,
            crate::model::CompiledPlanMutation::Set {
                field,
                value: crate::model::CompiledPlanValue::FromInput { input },
            } if field == field_id && input == input_id
        )
    })
}

/// The Record types a move answer may count for this request, or `None` when
/// the request changes no hierarchy parent and so answers no move.
fn hierarchy_move_record_types(
    request: &ActionSource,
    entity_id: Option<&str>,
    action_id: Option<&str>,
    access_profile: &str,
    registry: &CompiledRegistry,
) -> Option<BTreeSet<String>> {
    let moves = |entity: &crate::model::CompiledEntity| match request {
        ActionSource::Patch { changes, .. } => {
            entity_id == Some(entity.id.as_str())
                && crate::hierarchy::parent_field_id(entity)
                    .and_then(|parent| field_api_name(entity, parent))
                    .is_some_and(|parent| changes.iter().any(|change| change.field == parent))
        }
        ActionSource::Invoke { .. } => registry
            .actions()
            .actions
            .iter()
            .find(|action| action_id == Some(action.id.as_str()))
            .is_some_and(|action| crate::hierarchy::action_changes_parent(action, entity)),
        _ => false,
    };
    let mut moved = registry
        .entities()
        .values()
        .filter(|entity| moves(entity))
        .peekable();
    moved.peek()?;
    Some(
        moved
            .flat_map(|entity| {
                crate::hierarchy::collect_move_ref_entities(registry.entities(), &entity.id)
            })
            .filter(|(_, profiles)| profiles.contains(access_profile))
            .map(|(record_type, _)| record_type)
            .collect(),
    )
}

fn canonical_size(value: &Value) -> Result<usize, FixtureError> {
    canonicalize_json(value)
        .map(|bytes| bytes.len())
        .map_err(|_| FixtureError::JourneyShapeRefused)
}

/// Success token produced only after every selected journey and step has
/// matched. It has no serialization or public constructor.
struct SuccessfulFixtureJourneys {
    registry_revision: String,
    file_sha256: String,
    journey_ids: Vec<String>,
    candidate_binding_sha256: String,
}

impl fmt::Debug for SuccessfulFixtureJourneys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SuccessfulFixtureJourneys")
            .field("journey_count", &self.journey_ids.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct Observation {
    kind: ObservationKind,
}

#[derive(Clone)]
enum ObservationKind {
    Proposal {
        document: Value,
        etag: String,
    },
    Record {
        record_id: String,
        etag: String,
    },
    ActionConditions {
        if_match_by_input: BTreeMap<String, String>,
    },
    ActionApplication,
}

#[derive(Clone)]
struct ActionResultReference {
    record_id: String,
    revision: u64,
}

fn observed_record_id<'a>(
    observations: &'a BTreeMap<String, Observation>,
    reference: &str,
) -> Result<&'a str, FixtureError> {
    match &observations
        .get(reference)
        .ok_or(FixtureError::RequestConstructionRefused)?
        .kind
    {
        ObservationKind::Record { record_id, .. } => Ok(record_id),
        _ => Err(FixtureError::RequestConstructionRefused),
    }
}

fn observed_etag<'a>(
    observations: &'a BTreeMap<String, Observation>,
    reference: &str,
) -> Result<&'a str, FixtureError> {
    match &observations
        .get(reference)
        .ok_or(FixtureError::RequestConstructionRefused)?
        .kind
    {
        ObservationKind::Record { etag, .. } | ObservationKind::Proposal { etag, .. } => Ok(etag),
        _ => Err(FixtureError::RequestConstructionRefused),
    }
}

fn observed_condition_if_match(
    observations: &BTreeMap<String, Observation>,
    reference: &str,
    input_api_name: &str,
) -> Result<String, FixtureError> {
    match &observations
        .get(reference)
        .ok_or(FixtureError::RequestConstructionRefused)?
        .kind
    {
        ObservationKind::ActionConditions { if_match_by_input } => if_match_by_input
            .get(input_api_name)
            .cloned()
            .ok_or(FixtureError::RequestConstructionRefused),
        _ => Err(FixtureError::RequestConstructionRefused),
    }
}

/// Concrete state machine used only by the real-PostgreSQL integration gate.
///
/// The runner derives its identity from `registry_state` through the same
/// runtime pool used by the HTTP services, captures the prepared server's
/// router, and owns dispatch through receipt completion. It never exposes a
/// request or accepts a caller-created response. Otherwise a `postgres-test`
/// dependency could feed canned success documents into the state machine and
/// mint a receipt without exercising the Registry router or PostgreSQL. This
/// feature-gated seam is not available to ordinary tooling or runtime builds.
/// The production command path must receive equivalent dispatch and pool
/// identity directly from startup rather than accept an implementable executor.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub struct PostgresFixtureTestRunner {
    pool: RuntimePool,
    app: Router,
    posture: registry_platform_config::Posture,
    bearer_tokens: Vec<String>,
    bearer_index: usize,
    suite: ValidatedFixtureJourneys,
    candidate: ValidatedSchemaTestCandidate,
    execution_facts: SchemaTestExecutionFacts,
    journey_index: usize,
    step_index: usize,
    observations: BTreeMap<String, Observation>,
}

#[cfg(feature = "postgres-test")]
impl PostgresFixtureTestRunner {
    pub async fn prepare(
        package: &VerifiedPackage,
        sources: &SchemaTestSources<'_>,
        suite: &ValidatedFixtureJourneys,
        prepared: &PreparedServer,
        bearer_tokens: Vec<String>,
    ) -> Result<Self, FixtureError> {
        let (app, pool, posture) = prepared
            .fixture_runtime()
            .ok_or(FixtureError::ExecutionRefused)?;
        let step_count = suite
            .journeys
            .iter()
            .try_fold(0_usize, |count, journey| {
                count.checked_add(journey.steps.len())
            })
            .ok_or(FixtureError::JourneyBoundsRefused)?;
        if bearer_tokens.len() != step_count
            || bearer_tokens.iter().any(|token| {
                token.is_empty()
                    || token.len() > MAX_BEARER_TOKEN_BYTES
                    || token.bytes().any(|byte| {
                        !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
                    })
            })
        {
            return Err(FixtureError::RequestConstructionRefused);
        }
        let execution_facts = database_execution_facts(&pool).await?;
        let candidate = validate_schema_test_candidate(package, sources, &execution_facts, suite)?;
        Ok(Self {
            pool,
            app,
            posture,
            bearer_tokens,
            bearer_index: 0,
            suite: suite.clone(),
            candidate,
            execution_facts,
            journey_index: 0,
            step_index: 0,
            observations: BTreeMap::new(),
        })
    }

    fn current_step_failure(&self, error: FixtureError) -> FixtureError {
        match error {
            FixtureError::StepFailed { .. } => error,
            other => FixtureError::StepFailed {
                journey_index: self.journey_index,
                step_index: self.step_index,
                error: Box::new(other),
            },
        }
    }

    fn next_request(&self) -> Result<Option<Request<Body>>, FixtureError> {
        let Some(journey) = self.suite.journeys.get(self.journey_index) else {
            return Ok(None);
        };
        let step = journey
            .steps
            .get(self.step_index)
            .ok_or(FixtureError::ExecutionRefused)?;
        let bearer = self
            .bearer_tokens
            .get(self.bearer_index)
            .ok_or(FixtureError::ExecutionRefused)?;
        fixture_request(&journey.id, step, &self.observations, bearer).map(Some)
    }

    /// Execute every validated journey through the captured Registry router.
    /// A failure consumes the runner and therefore cannot be converted into a
    /// completed result or receipt by skipping the remaining steps.
    pub async fn run_all(mut self) -> Result<CompletedPostgresFixtureTest, FixtureError> {
        while let Some(request) = self
            .next_request()
            .map_err(|error| self.current_step_failure(error))?
        {
            let response = self
                .app
                .call(request)
                .await
                .map_err(|error| match error {})?;
            self.accept_current_response(response).await?;
        }
        self.finish().await
    }

    async fn accept_current_response(
        &mut self,
        response: Response<Body>,
    ) -> Result<(), FixtureError> {
        let step = self
            .suite
            .journeys
            .get(self.journey_index)
            .and_then(|journey| journey.steps.get(self.step_index))
            .cloned()
            .ok_or(FixtureError::ExecutionRefused)?;
        let actual = response.status().as_u16();
        if actual != step.expect.status {
            let (problem_code, problem_detail) = response_problem(response).await;
            return Err(
                self.current_step_failure(FixtureError::ResponseStatusMismatch {
                    expected: step.expect.status,
                    actual,
                    problem_code,
                    problem_detail,
                }),
            );
        }
        accept_response(
            &step,
            response,
            &mut self.observations,
            Some(&self.pool),
            self.posture == registry_platform_config::Posture::Development,
        )
        .await
        .map_err(|error| self.current_step_failure(error))?;
        self.bearer_index += 1;
        self.step_index += 1;
        let journey = self
            .suite
            .journeys
            .get(self.journey_index)
            .ok_or(FixtureError::ExecutionRefused)?;
        if self.step_index == journey.steps.len() {
            self.journey_index += 1;
            self.step_index = 0;
            self.observations.clear();
        }
        Ok(())
    }

    async fn finish(self) -> Result<CompletedPostgresFixtureTest, FixtureError> {
        if self.journey_index != self.suite.journeys.len()
            || self.step_index != 0
            || self.bearer_index != self.bearer_tokens.len()
        {
            return Err(FixtureError::ExecutionRefused);
        }
        let final_facts = database_execution_facts(&self.pool).await?;
        if final_facts != self.execution_facts {
            return Err(FixtureError::CandidateBindingRefused);
        }
        Ok(CompletedPostgresFixtureTest {
            successful: SuccessfulFixtureJourneys {
                registry_revision: self.suite.registry_revision.clone(),
                file_sha256: self.suite.file_sha256.clone(),
                journey_ids: sorted_journey_ids(&self.suite),
                candidate_binding_sha256: candidate_binding_sha256(&self.candidate),
            },
            candidate: self.candidate,
        })
    }
}

/// Completed result from the concrete real-PostgreSQL test runner. It exposes
/// receipt operations, never the candidate or a success-token constructor.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub struct CompletedPostgresFixtureTest {
    candidate: ValidatedSchemaTestCandidate,
    successful: SuccessfulFixtureJourneys,
}

#[cfg(feature = "postgres-test")]
impl CompletedPostgresFixtureTest {
    pub fn build_receipt(
        &self,
        suite: &ValidatedFixtureJourneys,
    ) -> Result<SchemaTestReceipt, FixtureError> {
        build_schema_test_receipt(&self.candidate, suite, &self.successful)
    }

    pub fn revalidate_receipt(
        &self,
        bytes: &[u8],
        suite: &ValidatedFixtureJourneys,
    ) -> Result<SchemaTestReceipt, FixtureError> {
        revalidate_schema_test_receipt(bytes, &self.candidate, suite)
    }
}

/// One private bearer credential bound to a validated journey step.
pub struct SchemaTestCredentialBinding {
    journey_id: String,
    step_id: String,
    bearer_token: Zeroizing<String>,
}

impl SchemaTestCredentialBinding {
    pub fn bearer(
        journey_id: impl Into<String>,
        step_id: impl Into<String>,
        bearer_token: Zeroizing<String>,
    ) -> Self {
        Self {
            journey_id: journey_id.into(),
            step_id: step_id.into(),
            bearer_token,
        }
    }
}

impl fmt::Debug for SchemaTestCredentialBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SchemaTestCredentialBinding")
            .field("journey_id", &self.journey_id)
            .field("step_id", &self.step_id)
            .finish_non_exhaustive()
    }
}

/// Closed credential inventory consumed by the schema-test executor.
pub struct SchemaTestCredentialBindings {
    bindings: Vec<SchemaTestCredentialBinding>,
}

impl SchemaTestCredentialBindings {
    /// Close the credential inventory against one exact validated suite before
    /// any database preparation is necessary. Every step requires one bearer
    /// value: the registry serves authenticated callers only.
    pub fn new(
        suite: &ValidatedFixtureJourneys,
        bindings: Vec<SchemaTestCredentialBinding>,
    ) -> Result<Self, FixtureError> {
        let result = Self { bindings };
        result.validate(suite)?;
        Ok(result)
    }

    fn validate(&self, suite: &ValidatedFixtureJourneys) -> Result<(), FixtureError> {
        let expected = suite.journeys.iter().flat_map(|journey| {
            journey
                .steps
                .iter()
                .map(move |step| (journey.id.as_str(), step.id.as_str()))
        });
        if self.bindings.len() > MAX_TOTAL_STEPS {
            return Err(FixtureError::JourneyBoundsRefused);
        }
        if self.bindings.len() != expected.clone().count() {
            return Err(FixtureError::RequestConstructionRefused);
        }
        let expected = expected.collect::<BTreeSet<_>>();
        let mut actual = BTreeSet::new();
        for binding in &self.bindings {
            if !valid_stable_id(&binding.journey_id) || !valid_stable_id(&binding.step_id) {
                return Err(FixtureError::RequestConstructionRefused);
            }
            let key = (binding.journey_id.as_str(), binding.step_id.as_str());
            if !expected.contains(&key)
                || !actual.insert(key)
                || !valid_bearer_token(&binding.bearer_token)
            {
                return Err(FixtureError::RequestConstructionRefused);
            }
        }
        Ok(())
    }

    fn into_map(self, suite: &ValidatedFixtureJourneys) -> Result<CredentialMap, FixtureError> {
        self.validate(suite)?;
        let mut actual = BTreeMap::new();
        for binding in self.bindings {
            let key = (binding.journey_id, binding.step_id);
            if actual.insert(key, binding.bearer_token).is_some() {
                return Err(FixtureError::RequestConstructionRefused);
            }
        }
        Ok(actual)
    }
}

fn valid_bearer_token(token: &str) -> bool {
    if token.is_empty() || token.len() > MAX_BEARER_TOKEN_BYTES {
        return false;
    }
    let mut segments = token.split('.');
    let valid_segment = |segment: &str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    matches!(
        (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ),
        (Some(header), Some(claims), Some(signature), None)
            if valid_segment(header) && valid_segment(claims) && valid_segment(signature)
    )
}

impl fmt::Debug for SchemaTestCredentialBindings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SchemaTestCredentialBindings")
            .field("binding_count", &self.bindings.len())
            .finish()
    }
}

/// Execute a pre-sign schema test through the production database and HTTP
/// services. The returned receipt is deterministic and non-authorizing.
pub async fn execute_schema_test(
    database: PreparedSchemaTestDatabase,
    config: &RuntimeConfig,
    package: &PreparedPackage,
    suite: &ValidatedFixtureJourneys,
    credentials: SchemaTestCredentialBindings,
) -> Result<SchemaTestReceipt, FixtureError> {
    let issuers = config
        .authenticator_issuers()
        .await
        .map_err(|_| FixtureError::RuntimeSetup(SchemaTestRuntimeSetupError::Authentication))?;
    execute_schema_test_with_issuers(database, config, package, suite, credentials, issuers).await
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn execute_schema_test_with_key_source_for_test(
    database: PreparedSchemaTestDatabase,
    config: &RuntimeConfig,
    package: &PreparedPackage,
    suite: &ValidatedFixtureJourneys,
    credentials: SchemaTestCredentialBindings,
    key_source: Arc<JwksFetcher>,
) -> Result<SchemaTestReceipt, FixtureError> {
    let issuers = config
        .authentication()
        .oidc()
        .issuers()
        .map(|entry| entry.authenticator_issuer(Arc::clone(&key_source)))
        .collect();
    execute_schema_test_with_issuers(database, config, package, suite, credentials, issuers).await
}

async fn execute_schema_test_with_issuers(
    database: PreparedSchemaTestDatabase,
    config: &RuntimeConfig,
    package: &PreparedPackage,
    suite: &ValidatedFixtureJourneys,
    credentials: SchemaTestCredentialBindings,
    issuers: Vec<AuthenticatorIssuer>,
) -> Result<SchemaTestReceipt, FixtureError> {
    // Credential coverage and mode are pure preflight. Keep this before even
    // reading candidate database facts so malformed inputs cannot trigger I/O.
    let credential_map = credentials.into_map(suite)?;
    let pool = database.pool();
    let initial_facts = database_execution_facts(&pool).await?;
    let (candidate, compiled) =
        validate_prepared_schema_test_candidate(package, &initial_facts, suite)?;
    let mut runtime =
        SchemaTestRuntime::new(database, config, compiled, issuers, initial_facts.clone()).await?;

    let result = run_schema_test_journeys(&mut runtime, suite, &credential_map).await;
    if let Some(worker) = runtime.application_worker.take() {
        worker
            .shutdown(config.operational_timeouts().shutdown_grace)
            .await;
    }
    result?;

    let final_facts = database_execution_facts(&runtime.pool).await?;
    // The database changed under the journeys, whatever the candidate is.
    if final_facts != runtime.initial_facts || !runtime.readiness.is_ready().await {
        return Err(FixtureError::ExecutionRefused);
    }
    let successful = SuccessfulFixtureJourneys {
        registry_revision: suite.registry_revision.clone(),
        file_sha256: suite.file_sha256.clone(),
        journey_ids: sorted_journey_ids(suite),
        candidate_binding_sha256: candidate_binding_sha256(&candidate),
    };
    build_schema_test_receipt(&candidate, suite, &successful)
}

async fn run_schema_test_journeys(
    runtime: &mut SchemaTestRuntime,
    suite: &ValidatedFixtureJourneys,
    credential_map: &CredentialMap,
) -> Result<(), FixtureError> {
    let mut bearer_index = 0usize;
    let mut observations = BTreeMap::new();
    for (journey_index, journey) in suite.journeys.iter().enumerate() {
        for (step_index, step) in journey.steps.iter().enumerate() {
            let step_failure = |error| FixtureError::StepFailed {
                journey_index,
                step_index,
                error: Box::new(error),
            };
            let bearer = credential_map
                .get(&(journey.id.clone(), step.id.clone()))
                .ok_or_else(|| step_failure(FixtureError::RequestConstructionRefused))?;
            let bearer_token = bearer.as_str();
            let wait = proposals::wait_seconds(step).map(|wait_seconds| {
                let deadline = tokio::time::Instant::now()
                    + std::time::Duration::from_secs(u64::from(wait_seconds));
                (deadline, wait_seconds)
            });
            let execute = async {
                runtime.authenticate_exact(step, bearer_token).await?;
                let response = if matches!(step.action, ActionSource::Import { .. }) {
                    runtime
                        .execute_import(step, &observations, bearer_token)
                        .await?
                } else if let Some((deadline, wait_seconds)) = wait {
                    runtime
                        .await_proposal(
                            &journey.id,
                            step,
                            &observations,
                            bearer_token,
                            deadline,
                            wait_seconds,
                        )
                        .await?
                } else {
                    let request = fixture_request(&journey.id, step, &observations, bearer_token)?;
                    runtime
                        .app
                        .call(request)
                        .await
                        .map_err(|error| match error {})?
                };
                let actual = response.status().as_u16();
                if actual != step.expect.status {
                    let (problem_code, problem_detail) = response_problem(response).await;
                    return Err(FixtureError::ResponseStatusMismatch {
                        expected: step.expect.status,
                        actual,
                        problem_code,
                        problem_detail,
                    });
                }
                accept_response(
                    step,
                    response,
                    &mut observations,
                    Some(&runtime.pool),
                    false,
                )
                .await
            };
            let result = if let Some((deadline, wait_seconds)) = wait {
                run_proposal_wait_step(deadline, wait_seconds, execute).await
            } else {
                execute.await
            };
            result.map_err(step_failure)?;
            bearer_index += 1;
        }
        observations.clear();
    }
    if bearer_index != credential_map.len() {
        return Err(FixtureError::ExecutionRefused);
    }
    Ok(())
}

async fn run_proposal_wait_step<T>(
    deadline: tokio::time::Instant,
    wait_seconds: u8,
    step: impl std::future::Future<Output = Result<T, FixtureError>>,
) -> Result<T, FixtureError> {
    match tokio::time::timeout_at(deadline, step).await {
        // A ready future can win even if it finished after the deadline.
        Ok(result) if tokio::time::Instant::now() < deadline => result,
        _ => Err(FixtureError::ProposalWaitTimedOut { wait_seconds }),
    }
}

async fn read_proposal_wait_response(
    app: &mut Router,
    request: Request<Body>,
    expected_status: u16,
    expected_fields: &Map<String, Value>,
) -> Result<Option<Response<Body>>, FixtureError> {
    let response = app.call(request).await.map_err(|error| match error {})?;
    if response.status().as_u16() != expected_status {
        return Ok(Some(response));
    }
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, MAX_RESPONSE_BYTES)
        .await
        .map_err(|_| FixtureError::ResponseTooLarge)?;
    let matched = serde_json::from_slice::<Value>(&bytes).is_ok_and(|document| {
        expected_fields
            .iter()
            .all(|(key, value)| document.get(key) == Some(value))
    });
    Ok(matched.then(|| Response::from_parts(parts, Body::from(bytes))))
}

/// The problem code and detail a status mismatch may name. A code is kept
/// only when the contract registers it for the status, and a detail only when
/// it is one of that problem's fixed texts. An action refusal's detail is the
/// project-authored label, which is never repeated (CFG-SEC-3); its refusal
/// code is named instead when it passes the local identifier grammar.
async fn response_problem(response: Response<Body>) -> (Option<String>, Option<String>) {
    let status = response.status().as_u16();
    let Ok(bytes) = to_bytes(response.into_body(), MAX_RESPONSE_BYTES).await else {
        return (None, None);
    };
    let Ok(problem) = serde_json::from_slice::<Value>(&bytes) else {
        return (None, None);
    };
    let Some(code) = problem.get("code").and_then(Value::as_str) else {
        return (None, None);
    };
    let Some((_, details)) = problem_contract(status, Some(code)) else {
        return (None, None);
    };
    let detail = if (status, code) == (422, "action.refused") {
        problem
            .get("refusalCode")
            .and_then(Value::as_str)
            .filter(|refusal| registry_platform_yaml::LocalId::new(*refusal).is_ok())
            .map(|refusal| format!("refusal code `{refusal}`"))
    } else {
        problem
            .get("detail")
            .and_then(Value::as_str)
            .filter(|detail| details.contains(detail))
            .map(str::to_owned)
    };
    (Some(code.to_owned()), detail)
}

#[cfg(feature = "runtime")]
fn build_schema_test_authenticator(
    registry: &CompiledRegistry,
    config: &RuntimeConfig,
    issuers: Vec<AuthenticatorIssuer>,
) -> Result<RegistryAuthenticator, FixtureError> {
    RegistryAuthenticator::with_issuers(
        registry,
        issuers,
        config.authentication().authority_claim_config(),
    )
    .map_err(|_| FixtureError::RuntimeSetup(SchemaTestRuntimeSetupError::Authentication))
    .map(|authenticator| authenticator.with_peer_policy(config.peer_policy()))
}

struct SchemaTestRuntime {
    app: Router,
    pool: RuntimePool,
    initial_facts: SchemaTestExecutionFacts,
    authenticator: Arc<RegistryAuthenticator>,
    readiness: Arc<SchemaTestReadiness>,
    registry: Arc<CompiledRegistry>,
    package_revision: String,
    schema_fingerprint: String,
    import_authority: ImportAuthorityOperatorService,
    /// The mutation service behind `app`, which a waiting Proposal step
    /// drives through the built-in application executor.
    mutations: Arc<PostgresRecordMutationService>,
    application_worker: Option<proposals::ApplicationWorker>,
}

impl SchemaTestRuntime {
    async fn new(
        database: PreparedSchemaTestDatabase,
        config: &RuntimeConfig,
        compiled: CompiledRegistry,
        issuers: Vec<AuthenticatorIssuer>,
        initial_facts: SchemaTestExecutionFacts,
    ) -> Result<Self, FixtureError> {
        let key_sources = issuers
            .iter()
            .map(|issuer| Arc::clone(issuer.key_source()))
            .collect::<Vec<_>>();
        for key_source in &key_sources {
            key_source.ensure_key_set().await.map_err(|_| {
                FixtureError::RuntimeSetup(SchemaTestRuntimeSetupError::Authentication)
            })?;
        }
        let pool = database.pool();
        let registry = Arc::new(compiled);
        // The schema test runs from operator tooling beside the runtime, so it
        // appends to the companion destination rather than contending for the
        // runtime's single-writer lock.
        let audit = crate::audit::RegistryAudit::open_companion(config)
            .await
            .map_err(|_| FixtureError::RuntimeSetup(SchemaTestRuntimeSetupError::Audit))?;
        let cursor_codec = Arc::new(
            config
                .cursor_codec()
                .map_err(|_| FixtureError::RuntimeSetup(SchemaTestRuntimeSetupError::Cursor))?,
        );
        // A reviewed submission records its pending authority delivery in the
        // same transaction, so the rehearsal activates the operator's review
        // authority bindings exactly as the server does. No review worker runs
        // here: the rehearsal never contacts the authority.
        let review_authorities =
            config
                .activate_review_authorities(&registry)
                .map_err(|error| {
                    FixtureError::RuntimeSetup(match error {
                        RuntimeConfigError::InvalidDeliveryKey { .. } => {
                            SchemaTestRuntimeSetupError::ReviewAuthorityKey(error.to_string())
                        }
                        _ => SchemaTestRuntimeSetupError::ReviewAuthorities,
                    })
                })?;
        let event_destinations = Arc::new(
            config
                .activate_event_destinations_with_review_authorities(
                    &registry,
                    review_authorities.as_deref(),
                )
                .map_err(|error| {
                    FixtureError::RuntimeSetup(SchemaTestRuntimeSetupError::EventDestinations(
                        error,
                    ))
                })?,
        );
        let authenticator = Arc::new(build_schema_test_authenticator(&registry, config, issuers)?);
        let readiness = Arc::new(SchemaTestReadiness {
            pool: pool.clone(),
            catalog_verifier: database.catalog_verifier(),
            key_sources,
        });
        if !readiness.is_ready().await {
            return Err(FixtureError::ExecutionRefused);
        }
        // The run seals encrypted fields with a key of its own, so it neither
        // reads nor needs the `fieldEncryption` key of the runtime file.
        let field_encryption = crate::runtime_config::declares_encrypted_fields(&registry)
            .then(|| FieldEncryptionService::ephemeral(registry.registry_id().to_owned()))
            .transpose()
            // new-code: allow(discarded-cause): the only cause is the random source of the system
            .map_err(|_| FixtureError::ExecutionRefused)?
            .map(Arc::new);
        let expected = database.expected().clone();
        let import_authority =
            database.import_authority_service(audit.clone(), Arc::clone(&registry));
        let read_identity = ReadRuntimeIdentity {
            package_revision: expected.activation_id.clone(),
            schema_fingerprint: expected.schema_fingerprint.clone(),
        };
        let records = PostgresRecordReadService::new(
            pool.clone(),
            Arc::clone(&registry),
            expected.clone(),
            database.lock_key(),
            config.operational_timeouts().record_lock,
            audit.clone(),
            Arc::clone(&cursor_codec),
        )
        .with_event_destinations(
            Some(Arc::clone(&event_destinations)),
            config.identity().instance_id(),
        );
        let records = Arc::new(match field_encryption.clone() {
            Some(field_encryption) => records.with_field_encryption(field_encryption),
            None => records,
        });
        let revisions = PostgresRevisionReadService::new(
            pool.clone(),
            Arc::clone(&registry),
            expected.clone(),
            database.lock_key(),
            config.operational_timeouts().record_lock,
            audit.clone(),
        )
        .with_event_destinations(
            Some(Arc::clone(&event_destinations)),
            config.identity().instance_id(),
        );
        let revisions = Arc::new(match field_encryption.clone() {
            Some(field_encryption) => revisions.with_field_encryption(field_encryption),
            None => revisions,
        });
        let evidence = config
            .activate_evidence(&registry)
            .map_err(|_| FixtureError::RuntimeSetup(SchemaTestRuntimeSetupError::Evidence))?;
        let mutations = PostgresRecordMutationService::new_with_event_destinations(
            pool.clone(),
            Arc::clone(&registry),
            expected.clone(),
            config.identity().instance_id(),
            database.lock_key(),
            config.operational_timeouts().record_lock,
            audit,
            Some(event_destinations),
        )
        .with_http_request_timeout(config.operational_timeouts().http_request);
        let mutations = match field_encryption.clone() {
            Some(field_encryption) => mutations.with_field_encryption(field_encryption),
            None => mutations,
        };
        let mutations = match review_authorities {
            Some(authorities) => mutations.with_review_result_source(authorities),
            None => mutations,
        };
        let mutations = Arc::new(match evidence {
            Some(evaluator) => mutations
                .with_evidence_evaluator(evaluator)
                .with_evidence_timeout(config.operational_timeouts().http_request),
            None => mutations,
        });
        let service = HttpService::new(
            Arc::clone(&registry),
            read_identity,
            records,
            Arc::clone(&readiness) as Arc<dyn ReadinessProbe>,
            cursor_codec,
        )
        .with_postgres_revisions(revisions)
        .with_postgres_mutations(Arc::clone(&mutations));
        let service = Arc::new(match field_encryption {
            Some(field_encryption) => service.with_field_encryption(field_encryption),
            None => service,
        });
        let app = crate::startup::with_request_timeout_for_test(
            crate::api::authenticated_router(service, Arc::clone(&authenticator)),
            config.operational_timeouts().http_request,
        );
        Ok(Self {
            app,
            pool,
            initial_facts,
            authenticator,
            readiness,
            registry,
            package_revision: expected.package_digest,
            schema_fingerprint: expected.schema_fingerprint,
            import_authority,
            mutations,
            application_worker: None,
        })
    }

    /// Read a Proposal until the response matches the step's expectation or
    /// the step deadline expires. Before each read the built-in executor runs
    /// the production automatic-application path until it has no due work or
    /// the step's deadline expires. Steps without a wait never start an attempt.
    async fn await_proposal(
        &mut self,
        journey_id: &str,
        step: &ValidatedStep,
        observations: &BTreeMap<String, Observation>,
        token: &str,
        deadline: tokio::time::Instant,
        wait_seconds: u8,
    ) -> Result<Response<Body>, FixtureError> {
        while tokio::time::Instant::now() < deadline {
            let worker = self.application_worker.get_or_insert_with(|| {
                proposals::ApplicationWorker::spawn(Arc::clone(&self.mutations))
            });
            if worker.run_once(deadline).await? {
                continue;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            let request = fixture_request(journey_id, step, observations, token)?;
            if let Some(response) = read_proposal_wait_response(
                &mut self.app,
                request,
                step.expect.status,
                &step.expect.fields,
            )
            .await?
            {
                return Ok(response);
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Err(FixtureError::ProposalWaitTimedOut { wait_seconds })
    }

    async fn authenticate_exact(
        &self,
        step: &ValidatedStep,
        token: &str,
    ) -> Result<(), FixtureError> {
        let verified = self
            .authenticator
            .verify_token(token)
            .await
            .map_err(fixture_verification_error)?;
        let mapped = self
            .authenticator
            .authenticate(token)
            .await
            .map_err(fixture_authentication_error)?;
        assert_exact_claims(
            &step.claims,
            &step.profile,
            &mapped,
            &verified.scopes.into_iter().collect(),
        )
    }

    async fn execute_import(
        &mut self,
        step: &ValidatedStep,
        observations: &BTreeMap<String, Observation>,
        token: &str,
    ) -> Result<Response<Body>, FixtureError> {
        let ActionSource::Import { items } = &step.action else {
            return Err(FixtureError::RequestConstructionRefused);
        };
        let mut input = Vec::new();
        for item in items {
            let data = resolve_fixture_value_refs(&Value::Object(item.clone()), observations)?;
            input.extend_from_slice(
                &canonicalize_json(&json!({"operation":"create", "data": data}))
                    .map_err(|_| FixtureError::RequestConstructionRefused)?,
            );
            input.push(b'\n');
        }
        let entity = step
            .entity
            .as_deref()
            .ok_or(FixtureError::RequestConstructionRefused)?;
        let plan = DataImportPlan::from_jsonl(
            &self.registry,
            entity,
            DataImportOperation::Create,
            &step.access_profile,
            &input,
        )
        .map_err(|_| FixtureError::RequestConstructionRefused)?;
        let max_items = i64::try_from(plan.item_count())
            .map_err(|_| FixtureError::RequestConstructionRefused)?;
        let input_digests = [plan.input_digest().to_owned()];
        let authority = self
            .import_authority
            .open(ImportAuthorityOpenRequest {
                entity_id: entity,
                profile_id: &step.access_profile,
                max_items,
                expires_in: std::time::Duration::from_secs(300),
                input_digests: &input_digests,
                operator_reference: "schema-test-import",
                reason: "execute declared fixture import",
            })
            .await
            .map_err(|_| FixtureError::ExecutionRefused)?;
        let result = self.execute_import_run(step, token, &plan).await;
        let close = self
            .import_authority
            .close(ImportAuthorityCloseRequest {
                authority_id: authority.authority_id,
                operator_reference: "schema-test-import",
                reason: "finish declared fixture import",
            })
            .await;
        if close.is_err() {
            return Err(FixtureError::ExecutionRefused);
        }
        result
    }

    async fn execute_import_run(
        &mut self,
        step: &ValidatedStep,
        token: &str,
        plan: &DataImportPlan,
    ) -> Result<Response<Body>, FixtureError> {
        let entity_id = step
            .entity
            .as_deref()
            .ok_or(FixtureError::RequestConstructionRefused)?;
        let entity_route = &self
            .registry
            .entities()
            .get(entity_id)
            .ok_or(FixtureError::RequestConstructionRefused)?
            .route;
        let ingestion_path = format!("/v1/records/{entity_route}/ingestion-runs");
        let mut path = ingestion_path.clone();
        path.push_str("?accessProfile=");
        percent_encode_query_value(&step.access_profile, &mut path);
        let create = json!({
            "operation": "create",
            "profileId": step.access_profile,
            "packageRevision": self.package_revision,
            "schemaFingerprint": self.schema_fingerprint,
            "inputDigest": plan.input_digest(),
            "inputLength": plan.input_length(),
            "itemCount": plan.item_count(),
            "chunkCount": plan.chunks().len(),
            "chunkAlgorithmVersion": crate::data::RUN_CHUNK_ALGORITHM_VERSION,
        });
        let response = self
            .app
            .call(authenticated_json_request(
                Method::POST,
                &path,
                token,
                &create,
            )?)
            .await
            .map_err(|error| match error {})?;
        if response.status() != StatusCode::CREATED {
            return Ok(response);
        }
        let body = to_bytes(response.into_body(), MAX_RESPONSE_BYTES)
            .await
            .map_err(|_| FixtureError::ResponseShapeRefused)?;
        let document = parse_json_strict(&body).map_err(|_| FixtureError::ResponseShapeRefused)?;
        let run_id = document
            .pointer("/run/runId")
            .and_then(Value::as_str)
            .ok_or(FixtureError::ResponseShapeRefused)?;
        let mut last = None;
        for chunk in plan.chunks() {
            let chunk_document = parse_json_strict(chunk.canonical_body())
                .map_err(|_| FixtureError::RequestConstructionRefused)?;
            let body = json!({
                "chunkIndex": chunk.index(),
                "items": chunk_document.get("items").cloned().ok_or(FixtureError::RequestConstructionRefused)?,
                "digest": chunk.digest(),
                "prefixDigest": chunk.prefix_digest(),
            });
            let mut chunk_path = format!("{ingestion_path}/{run_id}/chunks?accessProfile=");
            percent_encode_query_value(&step.access_profile, &mut chunk_path);
            let response = self
                .app
                .call(authenticated_json_request(
                    Method::POST,
                    &chunk_path,
                    token,
                    &body,
                )?)
                .await
                .map_err(|error| match error {})?;
            if response.status() != StatusCode::OK {
                return Ok(response);
            }
            last = Some(response);
        }
        last.ok_or(FixtureError::RequestConstructionRefused)
    }
}

/// A refusal that describes the token itself is a refused credential, as the
/// runtime authenticator treats it; a key source or configuration failure
/// is not.
fn fixture_verification_error(error: registry_platform_oidc::OidcError) -> FixtureError {
    use registry_platform_oidc::OidcError;
    match error {
        OidcError::IssuerMismatch { .. }
        | OidcError::MalformedToken
        | OidcError::AlgorithmNotAllowed
        | OidcError::TokenTypeNotAllowed
        | OidcError::MissingKid
        | OidcError::KidTooLong
        | OidcError::UnknownKid
        | OidcError::TokenExpired
        | OidcError::TokenNotYetValid
        | OidcError::AudienceMismatch
        | OidcError::SignatureInvalid
        | OidcError::InvalidToken
        | OidcError::InvalidTimeClaims
        | OidcError::ClientNotAllowed
        | OidcError::AssertionIssuerNotAllowed
        | OidcError::ActorKindConflict
        | OidcError::ActorKindMalformed
        | OidcError::DelegationNotAccepted => FixtureError::AuthenticationCredentialRefused,
        OidcError::IdentityOnly => FixtureError::AuthenticationActorKindMissing,
        _ => FixtureError::RequestConstructionRefused,
    }
}

fn fixture_authentication_error(error: crate::auth::AuthenticationError) -> FixtureError {
    match error {
        crate::auth::AuthenticationError::VerificationRefused => {
            FixtureError::AuthenticationCredentialRefused
        }
        _ => FixtureError::RequestConstructionRefused,
    }
}

fn authenticated_json_request(
    method: Method,
    path: &str,
    token: &str,
    document: &Value,
) -> Result<Request<Body>, FixtureError> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .body(json_body(document)?)
        .map_err(|_| FixtureError::RequestConstructionRefused)?;
    request.headers_mut().insert(
        CONTENT_TYPE,
        "application/json"
            .parse()
            .map_err(|_| FixtureError::RequestConstructionRefused)?,
    );
    request.headers_mut().insert(
        AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .map_err(|_| FixtureError::RequestConstructionRefused)?,
    );
    Ok(request)
}

fn assert_exact_claims(
    claims: &ClaimsSource,
    profile: &AccessProfileSource,
    mapped: &VerifiedRequestClaims,
    scopes: &BTreeSet<String>,
) -> Result<(), FixtureError> {
    let differs = |member: &str| {
        refuse(
            "breg.journeys.credential-claims",
            format!("/claims/{member}"),
            format!("the bearer token of this step does not carry what `claims.{member}` states, and the test runs a step only when the two match exactly; correct `claims.{member}`, or the person or credential the step uses"),
            "Correct the claims in the journeys, or the person or credential the step uses.",
        )
    };
    if scopes != &claims.scope_set() {
        return Err(differs("scopes"));
    }
    if mapped.principal_claim() != Some(profile.principal_claim.as_str())
        || mapped.principal() != claims.principal.as_deref()
    {
        return Err(differs("principal"));
    }
    if mapped.purpose() != claims.purpose.as_deref() {
        return Err(differs("purpose"));
    }
    for (name, expected) in &claims.direct_claims {
        if mapped.direct_claim(name).map(VerifiedClaimValue::values)
            != Some(expected.verified_value()?.values())
        {
            return Err(differs("directClaims"));
        }
    }
    let actual_names = profile
        .row_boundaries
        .iter()
        .filter_map(crate::contract::RowBoundarySource::claim)
        .filter(|claim| !crate::consent::is_reserved_claim(claim))
        .filter(|claim| mapped.direct_claim(claim).is_some())
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    if actual_names != claims.direct_claims.keys().cloned().collect() {
        return Err(differs("directClaims"));
    }
    Ok(())
}

struct SchemaTestReadiness {
    pool: RuntimePool,
    catalog_verifier: PreparedSchemaTestCatalogVerifier,
    /// The key source of every issuer entry.
    key_sources: Vec<Arc<JwksFetcher>>,
}

impl SchemaTestReadiness {
    async fn check(&self) -> Result<(), FixtureError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| FixtureError::ExecutionRefused)?;
        let maintenance = client
            .query_opt(
                "SELECT maintenance_status
                   FROM registry_internal.registry_state
                  WHERE singleton",
                &[],
            )
            .await
            .map_err(|_| FixtureError::ExecutionRefused)?
            .ok_or(FixtureError::CandidateBindingRefused)?
            .get::<_, String>(0);
        if maintenance != "ready" {
            return Err(FixtureError::CandidateBindingRefused);
        }
        self.catalog_verifier
            .verify()
            .await
            .map_err(|_| FixtureError::CandidateBindingRefused)?;
        for key_source in &self.key_sources {
            key_source
                .ensure_key_set()
                .await
                .map_err(|_| FixtureError::ExecutionRefused)?;
        }
        Ok(())
    }
}

impl ReadinessProbe for SchemaTestReadiness {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async move { self.check().await.is_ok() })
    }
}

async fn database_execution_facts(
    pool: &RuntimePool,
) -> Result<SchemaTestExecutionFacts, FixtureError> {
    let client = pool
        .get()
        .await
        .map_err(|_| FixtureError::ExecutionRefused)?;
    let row = client
        .query_one(
            "SELECT current_database(), current_setting('server_version_num'),
                    package_id, active_package_digest, schema_fingerprint,
                    maintenance_status
               FROM registry_internal.registry_state
              WHERE singleton",
            &[],
        )
        .await
        .map_err(|_| FixtureError::ExecutionRefused)?;
    let version = row
        .get::<_, String>(1)
        .parse::<u32>()
        .map_err(|_| FixtureError::ExecutionRefused)?;
    let postgres_major =
        u16::try_from(version / 10_000).map_err(|_| FixtureError::CandidateBindingRefused)?;
    Ok(SchemaTestExecutionFacts::from_database_snapshot(
        DatabaseExecutionSnapshot {
            current_database: row.get(0),
            package_id: row.get(2),
            package_digest: row.get(3),
            schema_fingerprint: row.get(4),
            postgres_major,
            maintenance_status: row.get(5),
        },
    ))
}

fn fixture_request(
    journey_id: &str,
    step: &ValidatedStep,
    observations: &BTreeMap<String, Observation>,
    bearer_token: &str,
) -> Result<Request<Body>, FixtureError> {
    if let ActionSource::Proposal { .. } = &step.action {
        return proposals::request(journey_id, step, observations, bearer_token);
    }
    let mut path = step.route.path().to_owned();
    let mut method = Method::GET;
    let mut body = Body::empty();
    let mut content_type = None;
    let mut if_match: Option<String> = None;
    let mut extra_query_options = Vec::new();
    match &step.action {
        ActionSource::Proposal { .. } => return Err(FixtureError::RequestConstructionRefused),
        ActionSource::Import { .. } => {
            return Err(FixtureError::RequestConstructionRefused);
        }
        ActionSource::Create { data } => {
            method = Method::POST;
            body = json_body(&json!({"data": resolve_fixture_value_refs(
                &Value::Object(data.clone()),
                observations
            )?}))?;
            content_type = Some("application/json");
        }
        ActionSource::Get { record_capture } => {
            let record_id = observed_record_id(observations, record_capture)?;
            path = path.replace("{record_id}", record_id);
        }
        ActionSource::List { .. } => {}
        ActionSource::Query {
            select,
            top,
            count,
            bbox,
        } => {
            extra_query_options =
                fixture_query_options(step, None, select, *top, *count, bbox.as_ref())?;
        }
        ActionSource::Lookup { selector, values } => {
            method = Method::POST;
            let document = if values.is_empty() {
                json!({"selector": selector})
            } else {
                json!({"selector": selector, "values": values})
            };
            body = json_body(&document)?;
            content_type = Some("application/json");
        }
        ActionSource::ReadPath {
            path: read_path,
            record_capture,
            select,
            top,
            count,
        } => {
            let record_id = observed_record_id(observations, record_capture)?;
            path = path.replace("{record_id}", record_id);
            extra_query_options =
                fixture_query_options(step, Some(read_path), select, *top, *count, None)?;
        }
        ActionSource::Patch {
            record_capture,
            etag_capture,
            changes,
        } => {
            let record_id = observed_record_id(observations, record_capture)?;
            let etag = observed_etag(observations, etag_capture)?;
            path = path.replace("{record_id}", record_id);
            method = Method::PATCH;
            body = json_body(&Value::Array(
                changes
                    .iter()
                    .map(|change| {
                        Ok(json!({
                            "op": "replace",
                            "path": format!("/data/{}", change.field),
                            "value": resolve_fixture_value_refs(&change.value, observations)?
                        }))
                    })
                    .collect::<Result<Vec<_>, FixtureError>>()?,
            ))?;
            content_type = Some("application/json-patch+json");
            if_match = Some(etag.to_owned());
        }
        ActionSource::Batch { items } => {
            method = Method::POST;
            body = json_body(&resolve_fixture_value_refs(
                &batch_body(items),
                observations,
            )?)?;
            content_type = Some("application/json");
        }
        ActionSource::TargetConditions { input } => {
            method = Method::POST;
            body = json_body(&json!({"input": resolve_fixture_value_refs(
                &Value::Object(input.clone()),
                observations
            )?}))?;
            content_type = Some("application/json");
        }
        ActionSource::Invoke {
            input,
            preconditions,
            ..
        } => {
            method = Method::POST;
            let mut envelope = Map::new();
            envelope.insert(
                "input".to_owned(),
                resolve_fixture_value_refs(&Value::Object(input.clone()), observations)?,
            );
            if !preconditions.is_empty() {
                envelope.insert(
                    "preconditions".to_owned(),
                    immediate_action_preconditions_body(preconditions, observations)?,
                );
            }
            body = json_body(&Value::Object(envelope))?;
            content_type = Some("application/json");
        }
    }
    if !path.starts_with('/') || path.contains(['?', '#']) || path.contains('{') {
        return Err(FixtureError::RequestConstructionRefused);
    }
    path.push_str("?accessProfile=");
    percent_encode_query_value(&step.access_profile, &mut path);
    for (name, value) in extra_query_options {
        path.push('&');
        path.push_str(name);
        path.push('=');
        percent_encode_query_value(&value, &mut path);
    }
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .body(body)
        .map_err(|_| FixtureError::RequestConstructionRefused)?;
    if let Some(value) = content_type {
        request.headers_mut().insert(
            CONTENT_TYPE,
            value
                .parse()
                .map_err(|_| FixtureError::RequestConstructionRefused)?,
        );
    }
    if matches!(
        step.action,
        ActionSource::Create { .. }
            | ActionSource::Patch { .. }
            | ActionSource::Batch { .. }
            | ActionSource::Invoke { .. }
    ) {
        let key_id = match &step.action {
            ActionSource::Invoke {
                idempotency_key: Some(key),
                ..
            } => key.as_str(),
            _ => step.id.as_str(),
        };
        let target_id = step
            .action_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .or(step.entity.as_deref())
            .ok_or(FixtureError::RequestConstructionRefused)?;
        let key = format!("fixture-{journey_id}-{target_id}-{key_id}");
        request.headers_mut().insert(
            "idempotency-key",
            key.parse()
                .map_err(|_| FixtureError::RequestConstructionRefused)?,
        );
    }
    if let Some(value) = if_match {
        request.headers_mut().insert(
            IF_MATCH,
            value
                .as_str()
                .parse()
                .map_err(|_| FixtureError::RequestConstructionRefused)?,
        );
    }
    request.headers_mut().insert(
        AUTHORIZATION,
        format!("Bearer {bearer_token}")
            .parse()
            .map_err(|_| FixtureError::RequestConstructionRefused)?,
    );
    Ok(request)
}

fn fixture_query_options(
    step: &ValidatedStep,
    _read_path: Option<&str>,
    select: &[String],
    top: Option<u16>,
    count: bool,
    bbox: Option<&BboxSource>,
) -> Result<Vec<(&'static str, String)>, FixtureError> {
    let mut parameters = Vec::new();
    if !select.is_empty() {
        let mut fields = select.to_vec();
        fields.sort();
        parameters.push(("$select", fields.join(",")));
    }
    if let Some(top) = top {
        parameters.push(("limit", top.to_string()));
    }
    if count {
        parameters.push(("$count", "true".to_owned()));
    }
    if let Some(bbox) = bbox {
        parameters.push(("bbox", parse_fixture_bbox(bbox)?.canonical_bbox_value()));
    }
    if step.access_profile.is_empty() {
        return Err(FixtureError::RequestConstructionRefused);
    }
    Ok(parameters)
}

trait FixtureBboxCanonical {
    fn canonical_bbox_value(&self) -> String;
}

impl FixtureBboxCanonical for crate::query::BboxClause {
    fn canonical_bbox_value(&self) -> String {
        format!(
            "{},{},{},{}",
            self.west(),
            self.south(),
            self.east(),
            self.north()
        )
    }
}

fn percent_encode_query_value(value: &str, output: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            output.push(char::from(byte));
        } else {
            output.push('%');
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
}

fn json_body(value: &Value) -> Result<Body, FixtureError> {
    let bytes = canonicalize_json(value).map_err(|_| FixtureError::RequestConstructionRefused)?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err(FixtureError::JourneyTooLarge);
    }
    Ok(Body::from(bytes))
}

fn batch_body(items: &[BatchItemSource]) -> Value {
    json!({
        "items": items.iter().map(|item| match item {
            BatchItemSource::Create { data } => json!({"operation":"create","data":data}),
        }).collect::<Vec<_>>()
    })
}

fn resolve_fixture_value_refs(
    value: &Value,
    observations: &BTreeMap<String, Observation>,
) -> Result<Value, FixtureError> {
    crate::example_references::resolve_record_references(value, |reference| {
        match &observations.get(reference)?.kind {
            ObservationKind::Record { record_id, .. } => Some(record_id.clone()),
            _ => None,
        }
    })
    .map_err(|_| FixtureError::RequestConstructionRefused)
}

fn immediate_action_preconditions_body(
    preconditions: &BTreeMap<String, ImmediateActionPreconditionSource>,
    observations: &BTreeMap<String, Observation>,
) -> Result<Value, FixtureError> {
    preconditions
        .iter()
        .map(|(input_api_name, condition)| {
            let if_match = match (
                condition.if_match.as_deref(),
                condition.condition_capture.as_deref(),
            ) {
                (Some(value), None) => {
                    validate_action_if_match(
                        &format!(
                            "{}/ifMatch",
                            member("/request/preconditions", input_api_name)
                        ),
                        value,
                    )?;
                    value.to_owned()
                }
                (None, Some(reference)) => {
                    observed_condition_if_match(observations, reference, input_api_name)?
                }
                _ => return Err(FixtureError::RequestConstructionRefused),
            };
            Ok((input_api_name.clone(), json!({"ifMatch": if_match})))
        })
        .collect::<Result<Map<String, Value>, FixtureError>>()
        .map(Value::Object)
}

async fn accept_response(
    step: &ValidatedStep,
    response: Response<Body>,
    observations: &mut BTreeMap<String, Observation>,
    _pool: Option<&RuntimePool>,
    allow_development_failed_check: bool,
) -> Result<(), FixtureError> {
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), MAX_RESPONSE_BYTES)
        .await
        .map_err(|_| FixtureError::ResponseTooLarge)?;
    let document = parse_json_strict(&bytes).map_err(|_| FixtureError::ResponseShapeRefused)?;
    assert_response_with_observations_for_posture(
        step,
        status,
        &document,
        observations,
        allow_development_failed_check,
    )?;
    if matches!(step.expect.outcome, ExpectedOutcome::Refusal) {
        let header_trace =
            response_trace_id(&headers).map_err(|_| FixtureError::ResponseShapeRefused)?;
        if document.get("traceId").and_then(Value::as_str) != Some(header_trace.as_str()) {
            return Err(FixtureError::ResponseShapeRefused);
        }
    }
    if !step.capture_results.is_empty() {
        if let ActionSource::Proposal { .. } = step.action {
            proposals::capture_results(step, &document, observations)?;
        } else {
            capture_immediate_action_results(step, &document, observations)?;
        }
    }
    if let Some(capture) = step.capture.as_ref() {
        let kind = capture_observation_kind(step, &headers, &document)?;
        observations.insert(capture.clone(), Observation { kind });
    }
    Ok(())
}

fn capture_observation_kind(
    step: &ValidatedStep,
    headers: &HeaderMap,
    document: &Value,
) -> Result<ObservationKind, FixtureError> {
    match step.action {
        ActionSource::Proposal { .. } => Ok(ObservationKind::Proposal {
            document: document.clone(),
            etag: headers
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .ok_or(FixtureError::ResponseShapeRefused)?
                .to_owned(),
        }),
        ActionSource::TargetConditions { .. } => Ok(ObservationKind::ActionConditions {
            if_match_by_input: parse_target_conditions(document)?,
        }),
        ActionSource::Invoke { .. } => {
            let application_id = document
                .get("applicationId")
                .and_then(Value::as_str)
                .filter(|value| {
                    uuid::Uuid::parse_str(value).is_ok_and(|id| id.to_string() == *value)
                })
                .ok_or(FixtureError::ResponseShapeRefused)?;
            let _ = application_id;
            parse_immediate_action_results(document)?;
            Ok(ObservationKind::ActionApplication)
        }
        _ => {
            let record_id = document
                .pointer("/data/recordId")
                .and_then(Value::as_str)
                .filter(|value| {
                    uuid::Uuid::parse_str(value).is_ok_and(|id| id.to_string() == *value)
                })
                .ok_or(FixtureError::ResponseShapeRefused)?;
            let etag = headers
                .get(ETAG)
                .and_then(|value| value.to_str().ok())
                .filter(|value| !value.is_empty() && value.len() <= MAX_BINDING_BYTES)
                .ok_or(FixtureError::ResponseShapeRefused)?;
            Ok(ObservationKind::Record {
                record_id: record_id.to_owned(),
                etag: etag.to_owned(),
            })
        }
    }
}

// This is a schema-test observation, not a runtime response or a target read.
// Only a successful authenticated apply may reach it. Preflight requires the
// selected profile's apply grant; subsequent API reads still need GET authority.

fn capture_immediate_action_results(
    step: &ValidatedStep,
    document: &Value,
    observations: &mut BTreeMap<String, Observation>,
) -> Result<(), FixtureError> {
    let results = parse_immediate_action_results(document)?;
    for (effect, capture) in &step.capture_results {
        let result = results
            .get(effect)
            .ok_or(FixtureError::ResponseShapeRefused)?;
        observations.insert(
            capture.clone(),
            Observation {
                kind: ObservationKind::Record {
                    record_id: result.record_id.clone(),
                    etag: format!("\"breg-action-result-{}\"", result.revision),
                },
            },
        );
    }
    Ok(())
}

#[cfg(test)]
fn assert_response(
    step: &ValidatedStep,
    status: StatusCode,
    document: &Value,
) -> Result<(), FixtureError> {
    assert_response_with_observations(step, status, document, &BTreeMap::new())
}

#[cfg(test)]
fn assert_response_with_observations(
    step: &ValidatedStep,
    status: StatusCode,
    document: &Value,
    observations: &BTreeMap<String, Observation>,
) -> Result<(), FixtureError> {
    assert_response_with_observations_for_posture(step, status, document, observations, false)
}

fn assert_response_with_observations_for_posture(
    step: &ValidatedStep,
    status: StatusCode,
    document: &Value,
    observations: &BTreeMap<String, Observation>,
    allow_development_failed_check: bool,
) -> Result<(), FixtureError> {
    if status.as_u16() != step.expect.status {
        return Err(FixtureError::ExpectationMismatch);
    }
    match step.expect.outcome {
        ExpectedOutcome::Refusal => {
            let (title, details) =
                problem_contract(step.expect.status, step.expect.problem_code.as_deref())
                    .ok_or(FixtureError::ResponseShapeRefused)?;
            let code = step
                .expect
                .problem_code
                .as_deref()
                .ok_or(FixtureError::ResponseShapeRefused)?;
            let mut keys = vec!["type", "title", "status", "detail", "code", "traceId"];
            let expected_detail = if code == "action.refused" {
                keys.push("refusalCode");
                if document.get("fieldPath").is_some() {
                    keys.push("fieldPath");
                    if !document
                        .get("fieldPath")
                        .and_then(Value::as_str)
                        .is_some_and(|path| {
                            step.problem_bindings.refusal_field_paths.contains(path)
                        })
                    {
                        return Err(FixtureError::ExpectationMismatch);
                    }
                }
                if document.get("refusalCode").and_then(Value::as_str)
                    != step.expect.refusal_code.as_deref()
                {
                    return Err(FixtureError::ExpectationMismatch);
                }
                Some(
                    step.problem_bindings
                        .refusal_label
                        .as_deref()
                        .ok_or(FixtureError::ResponseShapeRefused)?,
                )
            } else if code == "action.guard-failed" && document.get("guardReason").is_some() {
                keys.push("guardReason");
                let Some(reason) = document
                    .get("guardReason")
                    .and_then(Value::as_str)
                    .filter(|reason| registry_platform_yaml::LocalId::new(*reason).is_ok())
                else {
                    return Err(FixtureError::ResponseShapeRefused);
                };
                // A guard that authors a label answers with it as the detail.
                document
                    .get("detail")
                    .and_then(Value::as_str)
                    .filter(|detail| {
                        step.problem_bindings
                            .guard_labels
                            .contains(&(reason.to_owned(), (*detail).to_owned()))
                    })
            } else if let Some((entity, field, field_path)) = &step.problem_bindings.pattern_field {
                keys.extend(["fieldPath", "rule", "constraint"]);
                let constraint_id = crate::predicate::field_rule_id(field, "pattern");
                let expected_constraint = json!({
                    "recordType": entity,
                    "constraintId": constraint_id,
                    "field": field,
                });
                if document.get("fieldPath").and_then(Value::as_str) != Some(field_path.as_str())
                    || document.get("rule").and_then(Value::as_str) != Some("pattern")
                    || document.get("constraint") != Some(&expected_constraint)
                {
                    return Err(FixtureError::ExpectationMismatch);
                }
                Some("A field rule was not satisfied.")
            } else if code == "field.rule-failed" && document.get("constraint").is_some() {
                keys.extend(["fieldPath", "rule", "constraint"]);
                let locator = |name: &str| {
                    document
                        .get("constraint")
                        .and_then(|value| value.get(name))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .ok_or(FixtureError::ResponseShapeRefused)
                };
                let binding = step
                    .problem_bindings
                    .row_local_constraints
                    .get(&(locator("recordType")?, locator("constraintId")?))
                    .ok_or(FixtureError::ExpectationMismatch)?;
                if document.get("fieldPath").and_then(Value::as_str)
                    != Some(binding.field_path.as_str())
                    || document.get("rule").and_then(Value::as_str) != Some(binding.rule)
                    || document.get("constraint").and_then(Value::as_object)
                        != Some(&binding.constraint)
                {
                    return Err(FixtureError::ExpectationMismatch);
                }
                None
            } else if !step.problem_bindings.action_input_rules.is_empty()
                && document.get("fieldPath").is_some()
            {
                keys.push("fieldPath");
                let field_path = document.get("fieldPath").and_then(Value::as_str);
                let rule = document.get("rule");
                if rule.is_some() {
                    keys.push("rule");
                }
                if !step.problem_bindings.action_input_rules.iter().any(
                    |(bound_path, bound_rule)| {
                        field_path == Some(bound_path.as_str())
                            && rule.map(Value::as_str) == bound_rule.map(Some)
                    },
                ) {
                    return Err(FixtureError::ExpectationMismatch);
                }
                None
            } else {
                None
            };
            if code == ProblemCode::MutationProposalRequired.code() {
                keys.push("actions");
                if !document
                    .get("actions")
                    .and_then(Value::as_array)
                    .is_some_and(|actions| {
                        actions.iter().all(|action| {
                            action.as_str().is_some_and(|action| {
                                registry_platform_yaml::LocalId::new(action).is_ok()
                            })
                        })
                    })
                {
                    return Err(FixtureError::ResponseShapeRefused);
                }
            }
            if code == "request.invalid" && document.get("fieldPath").is_some() {
                keys.push("fieldPath");
                if !document
                    .get("fieldPath")
                    .and_then(Value::as_str)
                    .is_some_and(|path| {
                        step.problem_bindings.request_field_paths.contains(path)
                            || step.problem_bindings.record_request_locations
                                && (crate::problem_location::is_record_request_location(path)
                                    || path == crate::problem_location::IDEMPOTENCY_KEY_HEADER
                                    || path == crate::problem_location::IF_MATCH_HEADER)
                    })
                {
                    return Err(FixtureError::ExpectationMismatch);
                }
            }
            if code == "query.invalid" && document.get("fieldPath").is_some() {
                keys.push("fieldPath");
                if !document
                    .get("fieldPath")
                    .and_then(Value::as_str)
                    .is_some_and(crate::problem_location::is_query_parameter_location)
                {
                    return Err(FixtureError::ExpectationMismatch);
                }
            }
            if allow_development_failed_check && document.get("failedCheck").is_some() {
                let valid = document
                    .get("failedCheck")
                    .and_then(Value::as_str)
                    .is_some_and(|label| {
                        registry_platform_authcommon::FailedCheck::ALL
                            .iter()
                            .any(|check| check.as_str() == label)
                    });
                if !valid {
                    return Err(FixtureError::ResponseShapeRefused);
                }
                keys.push("failedCheck");
            }
            let object = exact_object(document, &keys)?;
            let trace_id = object
                .get("traceId")
                .and_then(Value::as_str)
                .ok_or(FixtureError::ResponseShapeRefused)?;
            TraceId::parse(trace_id).map_err(|_| FixtureError::ResponseShapeRefused)?;
            let expected_type = crate::problem::type_uri(code);
            if object.get("type").and_then(Value::as_str) != Some(expected_type.as_str())
                || object.get("title").and_then(Value::as_str) != Some(title)
                || object.get("status").and_then(Value::as_u64)
                    != Some(u64::from(step.expect.status))
                || !object
                    .get("detail")
                    .and_then(Value::as_str)
                    .is_some_and(|detail| {
                        expected_detail.map_or_else(
                            || details.contains(&detail),
                            |expected| detail == expected,
                        )
                    })
                || object.get("code").and_then(Value::as_str) != Some(code)
            {
                return Err(FixtureError::ExpectationMismatch);
            }
        }
        ExpectedOutcome::Success => match step.action {
            ActionSource::Proposal { .. } => proposals::assert_response(step, document)?,
            ActionSource::Import { .. } => {
                let object = exact_object(document, &["run", "receipt"])?;
                let run = object
                    .get("run")
                    .and_then(Value::as_object)
                    .ok_or(FixtureError::ResponseShapeRefused)?;
                let requested = match &step.action {
                    ActionSource::Import { items } => items.len() as u64,
                    _ => unreachable!(),
                };
                if run.get("status").and_then(Value::as_str) != Some("complete")
                    || run.get("complete").and_then(Value::as_bool) != Some(true)
                    || run.get("itemCount").and_then(Value::as_u64) != Some(requested)
                    || run.get("committedItems").and_then(Value::as_u64) != Some(requested)
                    || run.get("nextChunkIndex").and_then(Value::as_u64)
                        != run.get("chunkCount").and_then(Value::as_u64)
                {
                    return Err(FixtureError::ExpectationMismatch);
                }
            }
            ActionSource::List { .. }
            | ActionSource::Query { .. }
            | ActionSource::ReadPath { .. } => {
                let include_count = matches!(
                    step.action,
                    ActionSource::Query { count: true, .. }
                        | ActionSource::ReadPath { count: true, .. }
                );
                let expected_keys: &[&str] = if include_count {
                    &["items", "pageInfo", "meta", "count"]
                } else {
                    &["items", "pageInfo", "meta"]
                };
                let object = exact_object(document, expected_keys)?;
                assert_record_meta(object)?;
                let items = object
                    .get("items")
                    .and_then(Value::as_array)
                    .ok_or(FixtureError::ResponseShapeRefused)?;
                let page_info = object
                    .get("pageInfo")
                    .and_then(Value::as_object)
                    .ok_or(FixtureError::ResponseShapeRefused)?;
                let expected_count = step
                    .expect
                    .count
                    .or_else(|| step.expect.members.as_ref().map(|members| members.len()));
                if page_info.len() != 1
                    || !page_info.get("nextCursor").is_some_and(|cursor| {
                        cursor.is_null()
                            || cursor.as_str().is_some_and(|value| {
                                !value.is_empty() && value.len() <= MAX_BINDING_BYTES
                            })
                    })
                    || (step.expect.members.is_some()
                        && !page_info.get("nextCursor").is_some_and(Value::is_null))
                    || expected_count.is_some_and(|count| items.len() != count)
                    || (include_count
                        && object.get("count").and_then(Value::as_u64)
                            != expected_count.and_then(|count| u64::try_from(count).ok()))
                {
                    return Err(FixtureError::ExpectationMismatch);
                }
                if let Some(members) = &step.expect.members {
                    let mut expected = BTreeMap::new();
                    for (record_capture, member) in members {
                        let record_id = match &observations
                            .get(record_capture)
                            .ok_or(FixtureError::ExpectationMismatch)?
                            .kind
                        {
                            ObservationKind::Record { record_id, .. } => record_id,
                            _ => return Err(FixtureError::ExpectationMismatch),
                        };
                        if expected
                            .insert(record_id.as_str(), &member.fields)
                            .is_some()
                        {
                            return Err(FixtureError::ExpectationMismatch);
                        }
                    }
                    for item in items {
                        let record_id = item
                            .get("recordId")
                            .and_then(Value::as_str)
                            .ok_or(FixtureError::ResponseShapeRefused)?;
                        let fields = expected
                            .remove(record_id)
                            .ok_or(FixtureError::ExpectationMismatch)?;
                        assert_record_shape(item, &step.response_readable_fields, fields)?;
                    }
                    if !expected.is_empty() {
                        return Err(FixtureError::ExpectationMismatch);
                    }
                } else {
                    for item in items {
                        assert_record_shape(item, &step.response_readable_fields, &Map::new())?;
                    }
                }
            }
            ActionSource::Batch { .. } => {
                let object = exact_object(document, &["results", "snapshot"])?;
                assert_snapshot_reference(object)?;
                let results = crate::batch_result::results(document)
                    .ok_or(FixtureError::ResponseShapeRefused)?;
                if Some(results.len()) != step.expect.count {
                    return Err(FixtureError::ExpectationMismatch);
                }
                for result in results {
                    let object = exact_object(result, &["operation", "record", "etag"])?;
                    if object.get("operation").and_then(Value::as_str) != Some("create")
                        || object
                            .get("etag")
                            .and_then(Value::as_str)
                            .is_none_or(|etag| {
                                etag.len() <= 7
                                    || etag.len() > MAX_BINDING_BYTES
                                    || !etag.starts_with("\"breg-")
                                    || !etag.ends_with('"')
                            })
                    {
                        return Err(FixtureError::ResponseShapeRefused);
                    }
                    crate::batch_result::position(result)
                        .ok_or(FixtureError::ResponseShapeRefused)?;
                    let data = object["record"]["domainData"]
                        .as_object()
                        .ok_or(FixtureError::ResponseShapeRefused)?;
                    if !data
                        .keys()
                        .all(|field| step.response_readable_fields.contains(field.as_str()))
                    {
                        return Err(FixtureError::ExpectationMismatch);
                    }
                }
            }
            ActionSource::Create { .. } | ActionSource::Patch { .. } => {
                let mut keys = vec!["data", "meta"];
                admit_hierarchy_move(step, document, &mut keys)?;
                let object = exact_object(document, &keys)?;
                assert_record_meta(object)?;
                let member = object
                    .get("data")
                    .ok_or(FixtureError::ResponseShapeRefused)?;
                let member = exact_object(member, &["recordId", "revisionId", "domainData"])?;
                assert_record_members(member, &step.response_readable_fields, &step.expect.fields)?;
            }
            ActionSource::Get { .. } | ActionSource::Lookup { .. } => {
                let object = assert_single_record_envelope(document)?;
                assert_record_shape(
                    object
                        .get("data")
                        .ok_or(FixtureError::ResponseShapeRefused)?,
                    &step.response_readable_fields,
                    &step.expect.fields,
                )?;
            }
            ActionSource::TargetConditions { .. } => {
                parse_target_conditions(document)?;
            }
            ActionSource::Invoke { .. } => {
                let mut keys = vec!["applicationId", "action", "results"];
                admit_hierarchy_move(step, document, &mut keys)?;
                assert_immediate_action_shape(
                    document,
                    &keys,
                    step.action_id
                        .as_deref()
                        .ok_or(FixtureError::ResponseShapeRefused)?,
                )?;
            }
        },
    }
    Ok(())
}

fn parse_target_conditions(value: &Value) -> Result<BTreeMap<String, String>, FixtureError> {
    let object = exact_object(value, &["preconditions"])?;
    let preconditions = object
        .get("preconditions")
        .and_then(Value::as_object)
        .ok_or(FixtureError::ResponseShapeRefused)?;
    let mut result = BTreeMap::new();
    for (input, condition) in preconditions {
        if input.is_empty() || input.len() > MAX_IDENTIFIER_BYTES {
            return Err(FixtureError::ResponseShapeRefused);
        }
        let condition = exact_object(condition, &["ifMatch"])?;
        let if_match = condition
            .get("ifMatch")
            .and_then(Value::as_str)
            .ok_or(FixtureError::ResponseShapeRefused)?;
        validate_action_if_match("", if_match).map_err(|_| FixtureError::ResponseShapeRefused)?;
        result.insert(input.clone(), if_match.to_owned());
    }
    Ok(result)
}

/// Admit the `hierarchyMove` member of a write that can change a hierarchy
/// parent. The member stays optional, because a write that keeps the parent
/// answers none.
fn admit_hierarchy_move(
    step: &ValidatedStep,
    document: &Value,
    keys: &mut Vec<&'static str>,
) -> Result<(), FixtureError> {
    let Some(summary) = document.get("hierarchyMove") else {
        return Ok(());
    };
    let record_types = step
        .hierarchy_move
        .as_ref()
        .ok_or(FixtureError::ResponseShapeRefused)?;
    let summary = exact_object(summary, &["movedNodes", "records"])?;
    let records = summary["records"]
        .as_object()
        .ok_or(FixtureError::ResponseShapeRefused)?;
    if !summary["movedNodes"].is_u64()
        || records
            .iter()
            .any(|(record_type, count)| !record_types.contains(record_type) || !count.is_u64())
    {
        return Err(FixtureError::ResponseShapeRefused);
    }
    keys.push("hierarchyMove");
    Ok(())
}

fn assert_immediate_action_shape(
    value: &Value,
    keys: &[&str],
    action_id: &str,
) -> Result<(), FixtureError> {
    let object = exact_object(value, keys)?;
    let application_id = object
        .get("applicationId")
        .and_then(Value::as_str)
        .ok_or(FixtureError::ResponseShapeRefused)?;
    if !uuid::Uuid::parse_str(application_id)
        .is_ok_and(|parsed| parsed.to_string() == application_id)
        || object.get("action").and_then(Value::as_str) != Some(action_id)
    {
        return Err(FixtureError::ResponseShapeRefused);
    }
    parse_immediate_action_results(value)?;
    Ok(())
}

fn parse_immediate_action_results(
    value: &Value,
) -> Result<BTreeMap<String, ActionResultReference>, FixtureError> {
    let results = value
        .get("results")
        .and_then(Value::as_object)
        .ok_or(FixtureError::ResponseShapeRefused)?;
    let mut parsed = BTreeMap::new();
    for (effect, result) in results {
        if !valid_stable_id(effect) {
            return Err(FixtureError::ResponseShapeRefused);
        }
        let result = exact_object(result, &["recordType", "recordId", "revision"])?;
        let _record_type = result
            .get("recordType")
            .and_then(Value::as_str)
            .filter(|value| valid_stable_id(value))
            .ok_or(FixtureError::ResponseShapeRefused)?;
        let record_id = result
            .get("recordId")
            .and_then(Value::as_str)
            .filter(|value| uuid::Uuid::parse_str(value).is_ok_and(|id| id.to_string() == *value))
            .ok_or(FixtureError::ResponseShapeRefused)?;
        let revision = result
            .get("revision")
            .and_then(Value::as_u64)
            .filter(|revision| *revision > 0)
            .ok_or(FixtureError::ResponseShapeRefused)?;
        parsed.insert(
            effect.clone(),
            ActionResultReference {
                record_id: record_id.to_owned(),
                revision,
            },
        );
    }
    Ok(parsed)
}

fn exact_object<'a>(
    value: &'a Value,
    expected_keys: &[&str],
) -> Result<&'a Map<String, Value>, FixtureError> {
    let object = value
        .as_object()
        .ok_or(FixtureError::ResponseShapeRefused)?;
    if object.len() != expected_keys.len()
        || expected_keys.iter().any(|key| !object.contains_key(*key))
    {
        return Err(FixtureError::ResponseShapeRefused);
    }
    Ok(object)
}

fn assert_record_shape(
    value: &Value,
    readable_fields: &BTreeSet<String>,
    expected_fields: &Map<String, Value>,
) -> Result<(), FixtureError> {
    let object = value
        .as_object()
        .ok_or(FixtureError::ResponseShapeRefused)?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "recordId" | "revisionId" | "domainData"))
        || !["recordId", "revisionId", "domainData"]
            .iter()
            .all(|key| object.contains_key(*key))
    {
        return Err(FixtureError::ResponseShapeRefused);
    }
    assert_record_members(object, readable_fields, expected_fields)?;
    Ok(())
}

fn assert_snapshot_reference(object: &Map<String, Value>) -> Result<(), FixtureError> {
    let reference = object
        .get("snapshot")
        .and_then(Value::as_str)
        .ok_or(FixtureError::ResponseShapeRefused)?;
    crate::history_reference::SnapshotReference::parse(reference)
        .map_err(|_| FixtureError::ResponseShapeRefused)?;
    Ok(())
}

fn assert_record_members(
    object: &Map<String, Value>,
    readable_fields: &BTreeSet<String>,
    expected_fields: &Map<String, Value>,
) -> Result<(), FixtureError> {
    let identifier = object
        .get("recordId")
        .and_then(Value::as_str)
        .ok_or(FixtureError::ResponseShapeRefused)?;
    let revision = object
        .get("revisionId")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(FixtureError::ResponseShapeRefused)?;
    let data = object
        .get("domainData")
        .and_then(Value::as_object)
        .ok_or(FixtureError::ResponseShapeRefused)?;
    if revision == 0
        || !uuid::Uuid::parse_str(identifier).is_ok_and(|parsed| parsed.to_string() == identifier)
        || !data
            .keys()
            .all(|field| readable_fields.contains(field.as_str()))
        || expected_fields
            .iter()
            .any(|(field, expected)| data.get(field) != Some(expected))
    {
        return Err(FixtureError::ExpectationMismatch);
    }
    Ok(())
}

fn assert_single_record_envelope(value: &Value) -> Result<&Map<String, Value>, FixtureError> {
    let object = exact_object(value, &["data", "meta"])?;
    assert_record_meta(object)?;
    Ok(object)
}

fn assert_record_meta(object: &Map<String, Value>) -> Result<(), FixtureError> {
    let meta = object
        .get("meta")
        .and_then(Value::as_object)
        .ok_or(FixtureError::ResponseShapeRefused)?;
    if meta.len() != 3
        || ["registryId", "datasetId", "recordTypeId"]
            .iter()
            .any(|key| {
                meta.get(*key)
                    .and_then(Value::as_str)
                    .is_none_or(|value| value.is_empty() || value.len() > MAX_BINDING_BYTES)
            })
    {
        return Err(FixtureError::ResponseShapeRefused);
    }
    Ok(())
}

static HANDLER_FAILED_DETAILS: [&str; 1] =
    ["The action handler could not produce an accepted result."];

/// Static problem titles/details. Handler refusals resolve their exact label
/// from the compiled catalogue; planner and handler faults use closed kinds.
fn problem_contract(
    status: u16,
    code: Option<&str>,
) -> Option<(&'static str, &'static [&'static str])> {
    const WRITE_OUTSIDE_BOUNDARY: ProblemCode = ProblemCode::WriteOutsideBoundary;
    const WRITE_OUTSIDE_BOUNDARY_RESPONSE: (u16, &str) = (
        WRITE_OUTSIDE_BOUNDARY.status(),
        WRITE_OUTSIDE_BOUNDARY.code(),
    );
    const WRITE_OUTSIDE_BOUNDARY_DETAILS: &[&str] = &[WRITE_OUTSIDE_BOUNDARY.description()];
    const MUTATION_PROPOSAL_REQUIRED: ProblemCode = ProblemCode::MutationProposalRequired;
    const MUTATION_PROPOSAL_REQUIRED_RESPONSE: (u16, &str) = (
        MUTATION_PROPOSAL_REQUIRED.status(),
        MUTATION_PROPOSAL_REQUIRED.code(),
    );
    const MUTATION_PROPOSAL_REQUIRED_DETAILS: &[&str] = &[MUTATION_PROPOSAL_REQUIRED.description()];

    match (status, code?) {
        (400, "query.invalid") => Some(("Bad Request", &["The query request is invalid."])),
        (400, "request.invalid") => Some(("Bad Request", &["The request is invalid."])),
        (400, "access-profile.ambiguous") => Some((
            "Bad Request",
            &["Multiple access profiles admit this request on this route; select one with accessProfile."],
        )),
        (403, "profile.not-authorized") => Some((
            "Forbidden",
            &["No access profile admits this caller for this request."],
        )),
        WRITE_OUTSIDE_BOUNDARY_RESPONSE => Some((
            WRITE_OUTSIDE_BOUNDARY.title(),
            WRITE_OUTSIDE_BOUNDARY_DETAILS,
        )),
        (503, "action.evidence-failed") => Some((
            "Service Unavailable",
            &["The declared Evidence dependency could not be accepted."],
        )),
        (500, "action.handler-failed") => Some(("Internal Server Error", &HANDLER_FAILED_DETAILS)),
        (412, "action.guard-failed") => Some((
            "Precondition Failed",
            &["The action guard was not satisfied."],
        )),
        (422, "action.refused") => Some(("Unprocessable Entity", &[])),
        (422, "field.rule-failed") => Some((
            "Unprocessable Entity",
            &["A field rule was not satisfied."],
        )),
        (404, "resource.not-found") => {
            Some(("Not Found", &["The requested resource was not found."]))
        }
        (404, "lookup.unresolved") => Some((
            "Not Found",
            &["The lookup did not resolve exactly one record."],
        )),
        (409, "hierarchy.cycle") => Some((
            "Conflict",
            &["The write would create a cycle in the hierarchy."],
        )),
        (409, "hierarchy.move-too-large") => Some((
            "Conflict",
            &["The write would rewrite more closure rows than the limit allows."],
        )),
        (409, "hierarchy.too-deep") => Some((
            "Conflict",
            &["The write would exceed the maximum hierarchy depth."],
        )),
        (409, "mutation.conflict") => {
            Some(("Conflict", &["The mutation conflicts with current state."]))
        }
        MUTATION_PROPOSAL_REQUIRED_RESPONSE => Some((
            MUTATION_PROPOSAL_REQUIRED.title(),
            MUTATION_PROPOSAL_REQUIRED_DETAILS,
        )),
        (409, "idempotency.key-reused") => Some((
            "Conflict",
            &["The idempotency key is bound to another request."],
        )),
        (412, "precondition.failed") => Some((
            "Precondition Failed",
            &["The mutation precondition failed."],
        )),
        (415, "unsupported.media-type") => Some((
            "Unsupported Media Type",
            &["The request media type is not supported."],
        )),
        (428, "precondition.required") => Some((
            "Precondition Required",
            &["The mutation precondition is required."],
        )),
        (503, "source.unavailable") => Some((
            "Service Unavailable",
            &["The Registry data service is unavailable."],
        )),
        (503, "service.unavailable") => Some((
            "Service Unavailable",
            &["The Registry mutation service is unavailable."],
        )),
        _ => None,
    }
}

/// One exact source file supplied to the postgres-test-only candidate
/// validator. Paths are not authority: they must exactly match the
/// already-verified package closure.
#[cfg(any(test, feature = "postgres-test"))]
pub struct FixtureSourceFile<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
}

/// One exact project-owned planner or Evidence contract asset in declaring-origin-relative order.
#[cfg(any(test, feature = "postgres-test"))]
pub struct FixtureProjectAssetSource<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
}

/// One exact module source in package closure order.
#[cfg(any(test, feature = "postgres-test"))]
pub struct FixtureModuleSource<'a> {
    pub id: &'a str,
    pub path: &'a str,
    pub bytes: &'a [u8],
    pub assets: &'a [FixtureModuleAssetSource<'a>],
}

/// One exact module asset source in deterministic module-relative order.
#[cfg(any(test, feature = "postgres-test"))]
pub struct FixtureModuleAssetSource<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
}

/// Source-only candidate input. Deployment identity, compiler revision,
/// sequence, prior revision, PostgreSQL version, and schema fingerprint are
/// deliberately absent and cannot be asserted by a tooling caller.
#[cfg(any(test, feature = "postgres-test"))]
pub struct SchemaTestSources<'a> {
    pub project: FixtureSourceFile<'a>,
    pub project_assets: &'a [FixtureProjectAssetSource<'a>],
    pub modules: &'a [FixtureModuleSource<'a>],
    pub migration_plan: FixtureSourceFile<'a>,
}

/// Exact database facts captured by the sealed runner that executed the
/// journeys. There is intentionally no public constructor.
#[derive(Clone, Eq, PartialEq)]
struct SchemaTestExecutionFacts {
    current_database: String,
    package_id: String,
    package_digest: String,
    schema_fingerprint: String,
    postgres_major: u16,
    maintenance_status: String,
}

impl SchemaTestExecutionFacts {
    fn from_database_snapshot(snapshot: DatabaseExecutionSnapshot) -> Self {
        Self {
            current_database: snapshot.current_database,
            package_id: snapshot.package_id,
            package_digest: snapshot.package_digest,
            schema_fingerprint: snapshot.schema_fingerprint,
            postgres_major: snapshot.postgres_major,
            maintenance_status: snapshot.maintenance_status,
        }
    }
}

struct DatabaseExecutionSnapshot {
    current_database: String,
    package_id: String,
    package_digest: String,
    schema_fingerprint: String,
    postgres_major: u16,
    maintenance_status: String,
}

/// A Production-recompiled, VerifiedPackage-bound candidate paired with facts
/// from the same sealed database execution context. Fields and constructors
/// stay private so this type cannot become a self-asserted authority bag.
pub struct ValidatedSchemaTestCandidate {
    registry_revision: String,
    project_source_revision: String,
    compiler_source_revision: String,
    prior_package_digest: Option<String>,
    source_closure_sha256: String,
    migration_plan_sha256: String,
    postgres_major: u16,
    target_managed_schema_fingerprint: String,
}

impl fmt::Debug for ValidatedSchemaTestCandidate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedSchemaTestCandidate")
            .field("postgres_major", &self.postgres_major)
            .finish_non_exhaustive()
    }
}

/// The receipt `bregctl test` writes after every journey passed. The shared
/// reader checks and removes the header before the members are decoded, so
/// the header members are written from the format and never read.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SchemaTestReceipt {
    #[serde(skip_deserializing, default = "receipt_api_version")]
    api_version: String,
    #[serde(skip_deserializing, default = "receipt_kind")]
    kind: String,
    registry_revision: String,
    project_source_revision: String,
    compiler_source_revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    prior_package_digest: Option<String>,
    source_closure_sha256: String,
    migration_plan_sha256: String,
    #[serde(deserialize_with = "members::postgres_major")]
    postgres_major: u16,
    target_managed_schema_fingerprint: String,
    successful_journey_ids: Vec<String>,
    journey_file_sha256: String,
}

impl fmt::Debug for SchemaTestReceipt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SchemaTestReceipt")
            .field("postgres_major", &self.postgres_major)
            .field("journey_count", &self.successful_journey_ids.len())
            .finish_non_exhaustive()
    }
}

impl SchemaTestReceipt {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, FixtureError> {
        canonicalize_json(
            &serde_json::to_value(self).map_err(|_| FixtureError::ReceiptShapeRefused)?,
        )
        .map_err(|_| FixtureError::ReceiptShapeRefused)
    }

    pub fn successful_journey_ids(&self) -> &[String] {
        &self.successful_journey_ids
    }

    pub fn registry_revision(&self) -> &str {
        &self.registry_revision
    }

    pub fn project_source_revision(&self) -> &str {
        &self.project_source_revision
    }

    pub fn prior_package_digest(&self) -> Option<&str> {
        self.prior_package_digest.as_deref()
    }

    pub fn source_closure_sha256(&self) -> &str {
        &self.source_closure_sha256
    }

    pub fn migration_plan_sha256(&self) -> &str {
        &self.migration_plan_sha256
    }

    pub fn target_managed_schema_fingerprint(&self) -> &str {
        &self.target_managed_schema_fingerprint
    }

    pub fn journey_file_sha256(&self) -> &str {
        &self.journey_file_sha256
    }
}

fn receipt_api_version() -> String {
    RECEIPT_API_VERSION.to_owned()
}

fn receipt_kind() -> String {
    RECEIPT_KIND.to_owned()
}

/// Build a receipt only from the unforgeable all-success token and exact
/// candidate bytes. The receipt intentionally carries no signature, readiness,
/// activation intent, or authorization claim.
fn build_schema_test_receipt(
    candidate: &ValidatedSchemaTestCandidate,
    suite: &ValidatedFixtureJourneys,
    successful: &SuccessfulFixtureJourneys,
) -> Result<SchemaTestReceipt, FixtureError> {
    if successful.registry_revision != suite.registry_revision
        || successful.file_sha256 != suite.file_sha256
        || successful.journey_ids != sorted_journey_ids(suite)
        || successful.candidate_binding_sha256 != candidate_binding_sha256(candidate)
    {
        return Err(FixtureError::ReceiptBindingRefused);
    }
    Ok(receipt_for_candidate(candidate, suite))
}

/// Parse one canonical receipt and rederive every field from exact candidate
/// and journey bytes. This permits later package assembly to require the
/// evidence without treating the receipt as authority.
#[cfg(any(test, feature = "postgres-test"))]
fn revalidate_schema_test_receipt(
    bytes: &[u8],
    candidate: &ValidatedSchemaTestCandidate,
    suite: &ValidatedFixtureJourneys,
) -> Result<SchemaTestReceipt, FixtureError> {
    let receipt = parse_canonical_schema_test_receipt(bytes)?;
    if receipt != receipt_for_candidate(candidate, suite) {
        return Err(FixtureError::ReceiptBindingRefused);
    }
    Ok(receipt)
}

/// The source closure digest a schema-test receipt must carry for this
/// candidate, so tooling can name a stale closure instead of a generic
/// refusal.
pub fn schema_test_source_closure_sha256(
    package: &PreparedPackage,
) -> Result<String, FixtureError> {
    source_closure_sha256_from_package(package)
}

/// Validate a non-authorizing schema-test receipt against the exact unsigned
/// candidate package and reviewed journey suite. Every authoritative field is
/// rederived from package bytes. `postgresMajor` remains execution metadata,
/// but only a supported value can survive the exact receipt comparison.
pub fn validate_schema_test_receipt_for_package(
    bytes: &[u8],
    package: &PreparedPackage,
    suite: &ValidatedFixtureJourneys,
) -> Result<SchemaTestReceipt, FixtureError> {
    let receipt = parse_canonical_schema_test_receipt(bytes)?;
    let (candidate, _) =
        derive_prepared_schema_test_candidate(package, suite, receipt.postgres_major)?;
    if receipt != receipt_for_candidate(&candidate, suite) {
        return Err(FixtureError::ReceiptBindingRefused);
    }
    Ok(receipt)
}

fn parse_canonical_schema_test_receipt(bytes: &[u8]) -> Result<SchemaTestReceipt, FixtureError> {
    let receipt = read_schema_test_receipt(RECEIPT_FILE, bytes)?;
    if !(MIN_SUPPORTED_POSTGRES_MAJOR..=MAX_SUPPORTED_POSTGRES_MAJOR)
        .contains(&receipt.postgres_major)
    {
        return Err(FixtureError::ReceiptBindingRefused);
    }
    Ok(receipt)
}

/// The name `bregctl test` gives the receipt it writes.
pub const RECEIPT_FILE: &str = "schema-test-receipt.json";
const RECEIPT_REWRITE_ACTION: &str =
    "Run `bregctl test` again to write the receipt; do not edit it by hand.";

/// Read a schema-test receipt through the shared reader, naming it `file` in
/// diagnostics. A receipt is the canonical JSON `bregctl test` wrote, so the
/// reader's diagnostics come first and bytes in any other layout are then
/// refused at the document's start; no member is compared with a candidate
/// here.
pub fn read_schema_test_receipt(
    file: &str,
    bytes: &[u8],
) -> Result<SchemaTestReceipt, FixtureError> {
    if bytes.len() > MAX_RECEIPT_BYTES {
        let mut diagnostic = Diagnostic::error(
            "breg.receipt.too-large",
            "",
            format!(
                "the schema-test receipt is larger than {} KiB",
                MAX_RECEIPT_BYTES / 1024
            ),
            RECEIPT_REWRITE_ACTION,
        );
        diagnostic.artifact = Some(RECEIPT_KIND.to_owned());
        diagnostic.source = Some(Source {
            file: file.to_owned(),
            line: None,
            column: None,
        });
        return Err(FixtureError::ReceiptDocument(Report::new(vec![diagnostic])));
    }
    let decoded = registry_platform_yaml::Reader::new(file)
        .decode::<SchemaTestReceipt>(bytes, &Expect::one(&SCHEMA_TEST_RECEIPT_FORMAT))
        .map_err(FixtureError::ReceiptDocument)?;
    let canonical = decoded
        .value
        .canonical_bytes()
        .map_err(|_| FixtureError::ReceiptShapeRefused)?;
    if canonical != bytes {
        return Err(FixtureError::ReceiptDocument(Report::new(vec![decoded
            .document
            .diagnostic_at_value(
                Severity::Error,
                "breg.receipt.not-canonical",
                "",
                "the schema-test receipt is not laid out as the canonical JSON `bregctl test` writes",
                RECEIPT_REWRITE_ACTION,
            )])));
    }
    Ok(decoded.value)
}

fn receipt_for_candidate(
    candidate: &ValidatedSchemaTestCandidate,
    suite: &ValidatedFixtureJourneys,
) -> SchemaTestReceipt {
    SchemaTestReceipt {
        api_version: RECEIPT_API_VERSION.to_owned(),
        kind: RECEIPT_KIND.to_owned(),
        registry_revision: candidate.registry_revision.clone(),
        project_source_revision: candidate.project_source_revision.clone(),
        compiler_source_revision: candidate.compiler_source_revision.to_owned(),
        prior_package_digest: candidate.prior_package_digest.clone(),
        source_closure_sha256: candidate.source_closure_sha256.clone(),
        migration_plan_sha256: candidate.migration_plan_sha256.clone(),
        postgres_major: candidate.postgres_major,
        target_managed_schema_fingerprint: candidate.target_managed_schema_fingerprint.clone(),
        successful_journey_ids: sorted_journey_ids(suite),
        journey_file_sha256: suite.file_sha256.clone(),
    }
}

#[cfg(any(test, feature = "postgres-test"))]
fn validate_schema_test_candidate(
    package: &VerifiedPackage,
    sources: &SchemaTestSources<'_>,
    execution: &SchemaTestExecutionFacts,
    suite: &ValidatedFixtureJourneys,
) -> Result<ValidatedSchemaTestCandidate, FixtureError> {
    let manifest = package.manifest();
    if package.registry().revision() != suite.registry_revision
        || manifest.compiler.profile != PackageCompileProfile::Production
        || sources.project.path != manifest.sources.project
        || sources.project.bytes.is_empty()
        || sources.project.bytes.len() > MAX_SOURCE_BYTES
        || sources.migration_plan.path != "database/migration-plan.json"
        || sources.migration_plan.bytes.is_empty()
        || sources.migration_plan.bytes.len() > MAX_SOURCE_BYTES
        || execution.package_id != manifest.package_id
        || execution.package_digest != package.package_digest()
        || execution.schema_fingerprint != manifest.schema_fingerprint
        || execution.maintenance_status != "ready"
        || execution.current_database.is_empty()
        || execution.current_database.len() > MAX_BINDING_BYTES
        || !(MIN_SUPPORTED_POSTGRES_MAJOR..=MAX_SUPPORTED_POSTGRES_MAJOR)
            .contains(&execution.postgres_major)
        || !manifest_file_matches(
            manifest,
            PackageFileRole::SourceProject,
            sources.project.path,
            sources.project.bytes,
        )
        || manifest.sources.fixture_journeys != FIXTURE_JOURNEYS_PATH
        || !manifest_file_matches(
            manifest,
            PackageFileRole::FixtureJourneys,
            FIXTURE_JOURNEYS_PATH,
            &suite.file_bytes,
        )
    {
        return Err(FixtureError::CandidateBindingRefused);
    }

    let project = parse_project_yaml(sources.project.bytes)
        .map_err(|_| FixtureError::CandidateBindingRefused)?;
    if sources.modules.len() != manifest.sources.modules.len()
        || project.modules.len() != sources.modules.len()
    {
        return Err(FixtureError::CandidateBindingRefused);
    }
    validate_manifest_source_asset_inventory(manifest)?;
    let mut modules = Vec::with_capacity(sources.modules.len());
    let mut module_assets = validate_source_project_assets(manifest, sources.project_assets)?;
    for ((captured, locked), source) in manifest
        .sources
        .modules
        .iter()
        .zip(&project.modules)
        .zip(sources.modules)
    {
        if source.id != captured.id
            || source.path != captured.path
            || source.id != locked.id
            || source.bytes.is_empty()
            || source.bytes.len() > MAX_SOURCE_BYTES
            || !manifest_file_matches(
                manifest,
                PackageFileRole::SourceModule,
                source.path,
                source.bytes,
            )
        {
            return Err(FixtureError::CandidateBindingRefused);
        }
        let module =
            parse_module_yaml(source.bytes).map_err(|_| FixtureError::CandidateBindingRefused)?;
        let assets = validate_source_module_assets(manifest, captured, source)?;
        let digest = module_digest_with_assets(&module, &assets);
        if module.id != source.id
            || module.version != locked.version
            || locked.digest.as_deref() != Some(digest.as_str())
        {
            return Err(FixtureError::CandidateBindingRefused);
        }
        modules.push(module);
        module_assets.extend(assets);
    }

    let compiled = compile_project_with_assets(
        &project,
        &modules,
        &module_assets,
        CompileProfile::Production,
    )
    .map_err(|_| FixtureError::CandidateBindingRefused)?;
    if compiled != *package.registry() {
        return Err(FixtureError::CandidateBindingRefused);
    }
    let project_identity = compiled
        .package()
        .ok_or(FixtureError::CandidateBindingRefused)?;
    if manifest.migration_plan.reviewed_descriptors.is_empty()
        != package.reviewed_migration_plan().is_none()
    {
        return Err(FixtureError::CandidateBindingRefused);
    }
    let canonical_migration_plan = canonicalize_json(
        &serde_json::to_value(&manifest.migration_plan)
            .map_err(|_| FixtureError::CandidateBindingRefused)?,
    )
    .map_err(|_| FixtureError::CandidateBindingRefused)?;
    if canonical_migration_plan != sources.migration_plan.bytes {
        return Err(FixtureError::CandidateBindingRefused);
    }
    let migration_file = manifest
        .files
        .iter()
        .find(|file| file.role == PackageFileRole::MigrationPlan)
        .ok_or(FixtureError::CandidateBindingRefused)?;
    if migration_file.path != sources.migration_plan.path
        || migration_file.size != sources.migration_plan.bytes.len() as u64
        || migration_file.sha256 != sha256(sources.migration_plan.bytes)
    {
        return Err(FixtureError::CandidateBindingRefused);
    }

    Ok(ValidatedSchemaTestCandidate {
        registry_revision: compiled.revision().to_owned(),
        project_source_revision: project_identity.source_revision.clone(),
        compiler_source_revision: manifest.compiler.source_revision.clone(),
        prior_package_digest: manifest.migration_plan.from_package_digest.clone(),
        source_closure_sha256: source_closure_sha256(manifest, sources, suite),
        migration_plan_sha256: sha256(sources.migration_plan.bytes),
        postgres_major: execution.postgres_major,
        target_managed_schema_fingerprint: execution.schema_fingerprint.clone(),
    })
}

fn validate_prepared_schema_test_candidate(
    package: &PreparedPackage,
    execution: &SchemaTestExecutionFacts,
    suite: &ValidatedFixtureJourneys,
) -> Result<(ValidatedSchemaTestCandidate, CompiledRegistry), FixtureError> {
    let manifest = package.manifest();
    let package_digest = package
        .package_digest()
        .map_err(|_| FixtureError::CandidateBindingRefused)?;
    if execution.package_id != manifest.package_id
        || execution.package_digest != package_digest
        || execution.schema_fingerprint != manifest.schema_fingerprint
        || execution.maintenance_status != "ready"
        || execution.current_database.is_empty()
        || execution.current_database.len() > MAX_BINDING_BYTES
    {
        return Err(FixtureError::CandidateBindingRefused);
    }

    derive_prepared_schema_test_candidate(package, suite, execution.postgres_major)
}

fn derive_prepared_schema_test_candidate(
    package: &PreparedPackage,
    suite: &ValidatedFixtureJourneys,
    postgres_major: u16,
) -> Result<(ValidatedSchemaTestCandidate, CompiledRegistry), FixtureError> {
    let manifest = package.manifest();
    if manifest.compiler.profile != PackageCompileProfile::Production
        || !(MIN_SUPPORTED_POSTGRES_MAJOR..=MAX_SUPPORTED_POSTGRES_MAJOR).contains(&postgres_major)
        || manifest.sources.fixture_journeys != FIXTURE_JOURNEYS_PATH
        || !prepared_files_match_manifest(package)
    {
        return Err(FixtureError::CandidateBindingRefused);
    }

    let files = package.file_bytes();
    let project_bytes = files
        .get(&manifest.sources.project)
        .ok_or(FixtureError::CandidateBindingRefused)?;
    if project_bytes.is_empty() || project_bytes.len() > MAX_SOURCE_BYTES {
        return Err(FixtureError::CandidateBindingRefused);
    }
    let project =
        parse_project_yaml(project_bytes).map_err(|_| FixtureError::CandidateBindingRefused)?;
    if project.modules.len() != manifest.sources.modules.len() {
        return Err(FixtureError::CandidateBindingRefused);
    }
    validate_manifest_source_asset_inventory(manifest)?;
    let mut modules = Vec::with_capacity(manifest.sources.modules.len());
    let mut module_assets = prepared_project_assets(manifest, files)?;
    for (locked, captured) in project.modules.iter().zip(&manifest.sources.modules) {
        if locked.id != captured.id {
            return Err(FixtureError::CandidateBindingRefused);
        }
        let module_bytes = files
            .get(&captured.path)
            .ok_or(FixtureError::CandidateBindingRefused)?;
        if module_bytes.is_empty() || module_bytes.len() > MAX_SOURCE_BYTES {
            return Err(FixtureError::CandidateBindingRefused);
        }
        let assets = prepared_module_assets(manifest, captured, files)?;
        let module =
            parse_module_yaml(module_bytes).map_err(|_| FixtureError::CandidateBindingRefused)?;
        if module.id != captured.id
            || module.version != locked.version
            || locked.digest.as_deref()
                != Some(module_digest_with_assets(&module, &assets).as_str())
        {
            return Err(FixtureError::CandidateBindingRefused);
        }
        modules.push(module);
        module_assets.extend(assets);
    }
    let compiled = compile_project_with_assets(
        &project,
        &modules,
        &module_assets,
        CompileProfile::Production,
    )
    .map_err(|_| FixtureError::CandidateBindingRefused)?;
    let project_identity = compiled
        .package()
        .ok_or(FixtureError::CandidateBindingRefused)?;
    if compiled != *package.registry()
        || compiled.revision() != suite.registry_revision
        || compiled.registry_id() != manifest.package_id
    {
        return Err(FixtureError::CandidateBindingRefused);
    }
    let packaged_journeys = files
        .get(FIXTURE_JOURNEYS_PATH)
        .ok_or(FixtureError::CandidateBindingRefused)?;
    if packaged_journeys.as_slice() != suite.file_bytes.as_slice()
        || sha256(packaged_journeys) != suite.file_sha256
        || !manifest_file_matches(
            manifest,
            PackageFileRole::FixtureJourneys,
            FIXTURE_JOURNEYS_PATH,
            packaged_journeys,
        )
    {
        return Err(FixtureError::CandidateBindingRefused);
    }
    let migration_plan_bytes = files
        .get("database/migration-plan.json")
        .ok_or(FixtureError::CandidateBindingRefused)?;
    let canonical_migration_plan = canonicalize_json(
        &serde_json::to_value(&manifest.migration_plan)
            .map_err(|_| FixtureError::CandidateBindingRefused)?,
    )
    .map_err(|_| FixtureError::CandidateBindingRefused)?;
    if migration_plan_bytes.as_slice() != canonical_migration_plan.as_slice() {
        return Err(FixtureError::CandidateBindingRefused);
    }

    Ok((
        ValidatedSchemaTestCandidate {
            registry_revision: compiled.revision().to_owned(),
            project_source_revision: project_identity.source_revision.clone(),
            compiler_source_revision: manifest.compiler.source_revision.clone(),
            prior_package_digest: manifest.migration_plan.from_package_digest.clone(),
            source_closure_sha256: source_closure_sha256_from_package(package)?,
            migration_plan_sha256: sha256(migration_plan_bytes),
            postgres_major,
            target_managed_schema_fingerprint: manifest.schema_fingerprint.clone(),
        },
        compiled,
    ))
}

fn prepared_files_match_manifest(package: &PreparedPackage) -> bool {
    let files = package.file_bytes();
    if files.len() != package.manifest().files.len() {
        return false;
    }
    package.manifest().files.iter().all(|file| {
        files
            .get(&file.path)
            .is_some_and(|bytes| file.size == bytes.len() as u64 && file.sha256 == sha256(bytes))
    })
}

fn validate_manifest_source_asset_inventory(
    manifest: &crate::package::PackageManifest,
) -> Result<(), FixtureError> {
    let mut project_paths = BTreeSet::new();
    let mut prior_project_asset = None;
    for asset in &manifest.sources.project_assets {
        source_project_asset_path(asset)?;
        if prior_project_asset.is_some_and(|prior: &str| prior >= asset.as_str())
            || !project_paths.insert(asset.clone())
        {
            return Err(FixtureError::CandidateBindingRefused);
        }
        prior_project_asset = Some(asset.as_str());
    }
    let file_project_paths = manifest
        .files
        .iter()
        .filter(|file| {
            matches!(
                file.role,
                PackageFileRole::SourceProjectPlannerScript
                    | PackageFileRole::SourceProjectEvidenceContract
            )
        })
        .map(|file| file.path.clone())
        .collect::<BTreeSet<_>>();
    if project_paths != file_project_paths {
        return Err(FixtureError::CandidateBindingRefused);
    }
    for package_path in &manifest.sources.project_assets {
        let source_path = source_project_asset_path(package_path)?;
        let (role, _) = source_project_asset_policy(source_path)?;
        if manifest
            .files
            .iter()
            .filter(|file| &file.path == package_path && file.role == role)
            .count()
            != 1
        {
            return Err(FixtureError::CandidateBindingRefused);
        }
    }

    let mut declared_paths = BTreeSet::new();
    for module in &manifest.sources.modules {
        let mut prior_asset = None;
        for asset in &module.assets {
            let package_path = source_module_asset_package_path(&module.id, asset)?;
            if prior_asset.is_some_and(|prior: &str| prior >= asset.as_str())
                || !declared_paths.insert(package_path)
            {
                return Err(FixtureError::CandidateBindingRefused);
            }
            prior_asset = Some(asset.as_str());
        }
    }
    let file_paths = manifest
        .files
        .iter()
        .filter(|file| {
            matches!(
                file.role,
                PackageFileRole::SourceModuleAsset | PackageFileRole::SourceModulePlannerScript
            )
        })
        .map(|file| file.path.clone())
        .collect::<BTreeSet<_>>();
    if declared_paths != file_paths {
        return Err(FixtureError::CandidateBindingRefused);
    }
    for module in &manifest.sources.modules {
        for asset in &module.assets {
            let path = source_module_asset_package_path(&module.id, asset)?;
            let (role, _) = source_module_asset_policy(asset)?;
            if manifest
                .files
                .iter()
                .filter(|file| file.path == path && file.role == role)
                .count()
                != 1
            {
                return Err(FixtureError::CandidateBindingRefused);
            }
        }
    }
    Ok(())
}

#[cfg(any(test, feature = "postgres-test"))]
fn validate_source_project_assets(
    manifest: &crate::package::PackageManifest,
    sources: &[FixtureProjectAssetSource<'_>],
) -> Result<Vec<ModuleAssetSource>, FixtureError> {
    if sources.len() != manifest.sources.project_assets.len() {
        return Err(FixtureError::CandidateBindingRefused);
    }
    manifest
        .sources
        .project_assets
        .iter()
        .zip(sources)
        .map(|(expected_package_path, source)| {
            let expected_source_path = source_project_asset_path(expected_package_path)?;
            let (role, maximum_bytes) = source_project_asset_policy(expected_source_path)?;
            if source.path != expected_source_path
                || source.bytes.is_empty()
                || source.bytes.len() > maximum_bytes
                || !manifest_file_matches(manifest, role, expected_package_path, source.bytes)
            {
                return Err(FixtureError::CandidateBindingRefused);
            }
            Ok(ModuleAssetSource {
                module: None,
                path: source.path.to_owned(),
                bytes: source.bytes.to_vec(),
            })
        })
        .collect()
}

#[cfg(any(test, feature = "postgres-test"))]
fn validate_source_module_assets(
    manifest: &crate::package::PackageManifest,
    captured: &crate::package::CapturedModule,
    source: &FixtureModuleSource<'_>,
) -> Result<Vec<ModuleAssetSource>, FixtureError> {
    if source.assets.len() != captured.assets.len() {
        return Err(FixtureError::CandidateBindingRefused);
    }
    let mut assets = Vec::with_capacity(source.assets.len());
    let mut seen = BTreeSet::new();
    for (expected, asset) in captured.assets.iter().zip(source.assets) {
        let package_path = source_module_asset_package_path(&captured.id, asset.path)?;
        let (role, maximum_bytes) = source_module_asset_policy(asset.path)?;
        if asset.path != expected
            || asset.bytes.is_empty()
            || asset.bytes.len() > maximum_bytes
            || !seen.insert(asset.path)
            || !manifest_file_matches(manifest, role, &package_path, asset.bytes)
        {
            return Err(FixtureError::CandidateBindingRefused);
        }
        assets.push(ModuleAssetSource {
            module: Some(source.id.to_owned()),
            path: asset.path.to_owned(),
            bytes: asset.bytes.to_vec(),
        });
    }
    Ok(assets)
}

fn prepared_project_assets(
    manifest: &crate::package::PackageManifest,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<ModuleAssetSource>, FixtureError> {
    manifest
        .sources
        .project_assets
        .iter()
        .map(|package_path| {
            let source_path = source_project_asset_path(package_path)?;
            let (role, maximum_bytes) = source_project_asset_policy(source_path)?;
            let bytes = files
                .get(package_path)
                .ok_or(FixtureError::CandidateBindingRefused)?;
            if bytes.is_empty()
                || bytes.len() > maximum_bytes
                || !manifest_file_matches(manifest, role, package_path, bytes)
            {
                return Err(FixtureError::CandidateBindingRefused);
            }
            Ok(ModuleAssetSource {
                module: None,
                path: source_path.to_owned(),
                bytes: bytes.clone(),
            })
        })
        .collect()
}

fn prepared_module_assets(
    manifest: &crate::package::PackageManifest,
    captured: &crate::package::CapturedModule,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<ModuleAssetSource>, FixtureError> {
    let mut assets = Vec::with_capacity(captured.assets.len());
    for asset in &captured.assets {
        let package_path = source_module_asset_package_path(&captured.id, asset)?;
        let bytes = files
            .get(&package_path)
            .ok_or(FixtureError::CandidateBindingRefused)?;
        let (role, maximum_bytes) = source_module_asset_policy(asset)?;
        if bytes.is_empty()
            || bytes.len() > maximum_bytes
            || !manifest_file_matches(manifest, role, &package_path, bytes)
        {
            return Err(FixtureError::CandidateBindingRefused);
        }
        assets.push(ModuleAssetSource {
            module: Some(captured.id.clone()),
            path: asset.clone(),
            bytes: bytes.clone(),
        });
    }
    Ok(assets)
}

fn source_module_asset_package_path(
    module_id: &str,
    asset_path: &str,
) -> Result<String, FixtureError> {
    if !valid_stable_id(module_id)
        || asset_path.is_empty()
        || asset_path.len() > 256
        || asset_path.contains('\\')
        || asset_path.starts_with('/')
        || asset_path.ends_with('/')
        || (!asset_path.ends_with(".sql") && !asset_path.ends_with(".rhai"))
        || asset_path == "module.yaml"
    {
        return Err(FixtureError::CandidateBindingRefused);
    }
    let mut components = 0usize;
    for component in asset_path.split('/') {
        components += 1;
        if component.is_empty() || component == "." || component == ".." {
            return Err(FixtureError::CandidateBindingRefused);
        }
    }
    if components > 12 {
        return Err(FixtureError::CandidateBindingRefused);
    }
    Ok(format!("source/modules/{module_id}/{asset_path}"))
}

fn source_module_asset_policy(asset_path: &str) -> Result<(PackageFileRole, usize), FixtureError> {
    if asset_path.ends_with(".sql") {
        Ok((PackageFileRole::SourceModuleAsset, MAX_DERIVED_SQL_BYTES))
    } else if asset_path.ends_with(".rhai") {
        Ok((
            PackageFileRole::SourceModulePlannerScript,
            MAX_RHAI_PLANNER_SOURCE_BYTES as usize,
        ))
    } else {
        Err(FixtureError::CandidateBindingRefused)
    }
}

fn source_project_asset_policy(
    source_path: &str,
) -> Result<(PackageFileRole, usize), FixtureError> {
    if crate::action_evidence_contracts::valid_contract_path(source_path) {
        Ok((
            PackageFileRole::SourceProjectEvidenceContract,
            crate::action_evidence_contracts::MAX_EVIDENCE_CONTRACT_BYTES,
        ))
    } else if source_path.ends_with(".rhai") {
        Ok((
            PackageFileRole::SourceProjectPlannerScript,
            MAX_RHAI_PLANNER_SOURCE_BYTES as usize,
        ))
    } else {
        Err(FixtureError::CandidateBindingRefused)
    }
}

fn source_project_asset_path(package_path: &str) -> Result<&str, FixtureError> {
    let source_path = package_path
        .strip_prefix("source/project/")
        .ok_or(FixtureError::CandidateBindingRefused)?;
    if source_path.is_empty()
        || source_path.len() > 256
        || source_path.contains('\\')
        || source_path.starts_with('/')
        || source_path.ends_with('/')
        || (!source_path.ends_with(".rhai")
            && !crate::action_evidence_contracts::valid_contract_path(source_path))
    {
        return Err(FixtureError::CandidateBindingRefused);
    }
    let mut components = 0usize;
    for component in source_path.split('/') {
        components += 1;
        if component.is_empty() || component == "." || component == ".." {
            return Err(FixtureError::CandidateBindingRefused);
        }
    }
    if components > 12 || format!("source/project/{source_path}") != package_path {
        return Err(FixtureError::CandidateBindingRefused);
    }
    Ok(source_path)
}

fn manifest_file_matches(
    manifest: &crate::package::PackageManifest,
    role: PackageFileRole,
    path: &str,
    bytes: &[u8],
) -> bool {
    manifest.files.iter().any(|file| {
        file.role == role
            && file.path == path
            && file.size == bytes.len() as u64
            && file.sha256 == sha256(bytes)
    })
}

#[cfg(any(test, feature = "postgres-test"))]
fn source_closure_sha256(
    manifest: &crate::package::PackageManifest,
    sources: &SchemaTestSources<'_>,
    suite: &ValidatedFixtureJourneys,
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"breg-schema-test-source-closure-v2\0");
    digest_part(
        &mut digest,
        sources.project.path.as_bytes(),
        sources.project.bytes,
    );
    for asset in sources.project_assets {
        let path = format!("source/project/{}", asset.path);
        digest_part(&mut digest, path.as_bytes(), asset.bytes);
    }
    for source in sources.modules {
        digest_part(&mut digest, source.id.as_bytes(), source.path.as_bytes());
        digest_part(&mut digest, source.path.as_bytes(), source.bytes);
        for asset in source.assets {
            let path = format!("source/modules/{}/{}", source.id, asset.path);
            digest_part(&mut digest, path.as_bytes(), asset.bytes);
        }
    }
    digest_part(
        &mut digest,
        FIXTURE_JOURNEYS_PATH.as_bytes(),
        &suite.file_bytes,
    );
    digest_reviewed_migration_files(&mut digest, manifest);
    encoded_sha256(digest.finalize().as_slice())
}

fn source_closure_sha256_from_package(package: &PreparedPackage) -> Result<String, FixtureError> {
    let manifest = package.manifest();
    let files = package.file_bytes();
    let project_bytes = files
        .get(&manifest.sources.project)
        .ok_or(FixtureError::CandidateBindingRefused)?;
    let mut digest = Sha256::new();
    digest.update(b"breg-schema-test-source-closure-v2\0");
    digest_part(
        &mut digest,
        manifest.sources.project.as_bytes(),
        project_bytes,
    );
    for asset in &manifest.sources.project_assets {
        let bytes = files
            .get(asset)
            .ok_or(FixtureError::CandidateBindingRefused)?;
        digest_part(&mut digest, asset.as_bytes(), bytes);
    }
    for module in &manifest.sources.modules {
        let bytes = files
            .get(&module.path)
            .ok_or(FixtureError::CandidateBindingRefused)?;
        digest_part(&mut digest, module.id.as_bytes(), module.path.as_bytes());
        digest_part(&mut digest, module.path.as_bytes(), bytes);
        for asset in &module.assets {
            let path = format!("source/modules/{}/{}", module.id, asset);
            let bytes = files
                .get(&path)
                .ok_or(FixtureError::CandidateBindingRefused)?;
            digest_part(&mut digest, path.as_bytes(), bytes);
        }
    }
    let journeys = files
        .get(FIXTURE_JOURNEYS_PATH)
        .ok_or(FixtureError::CandidateBindingRefused)?;
    digest_part(&mut digest, FIXTURE_JOURNEYS_PATH.as_bytes(), journeys);
    digest_reviewed_migration_files(&mut digest, manifest);
    Ok(encoded_sha256(digest.finalize().as_slice()))
}

/// Reviewed migration files are review input the package carries beside its
/// sources, so the closure binds each one by its path and its manifest
/// digest. A receipt therefore goes stale when a reviewed descriptor, its SQL,
/// or its rehearsal evidence changes, even though the compiled model does not.
fn digest_reviewed_migration_files(
    digest: &mut Sha256,
    manifest: &crate::package::PackageManifest,
) {
    for file in manifest.files.iter().filter(|file| {
        matches!(
            file.role,
            PackageFileRole::ReviewedMigrationDescriptor
                | PackageFileRole::ReviewedMigrationStepSql
                | PackageFileRole::ReviewedMigrationAssertionSql
                | PackageFileRole::MigrationRehearsalReceipt
                | PackageFileRole::MigrationRehearsalFixture
        )
    }) {
        digest_part(digest, file.path.as_bytes(), file.sha256.as_bytes());
    }
}

fn candidate_binding_sha256(candidate: &ValidatedSchemaTestCandidate) -> String {
    let mut digest = Sha256::new();
    digest.update(b"breg-schema-test-candidate-binding-v2\0");
    for value in [
        candidate.registry_revision.as_bytes(),
        candidate
            .prior_package_digest
            .as_deref()
            .unwrap_or("")
            .as_bytes(),
        candidate.source_closure_sha256.as_bytes(),
        candidate.migration_plan_sha256.as_bytes(),
        candidate.target_managed_schema_fingerprint.as_bytes(),
    ] {
        digest.update((value.len() as u64).to_be_bytes());
        digest.update(value);
    }
    digest.update(candidate.postgres_major.to_be_bytes());
    encoded_sha256(digest.finalize().as_slice())
}

fn digest_part(digest: &mut Sha256, name: &[u8], bytes: &[u8]) {
    digest.update((name.len() as u64).to_be_bytes());
    digest.update(name);
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

fn sorted_journey_ids(suite: &ValidatedFixtureJourneys) -> Vec<String> {
    let mut ids = suite
        .journeys
        .iter()
        .map(|journey| journey.id.clone())
        .collect::<Vec<_>>();
    ids.sort();
    ids
}

fn valid_stable_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_IDENTIFIER_BYTES
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn operation_method(operation: Operation) -> HttpMethod {
    match operation {
        Operation::Create
        | Operation::Lookup
        | Operation::Batch
        | Operation::Invoke
        | Operation::Import
        | Operation::Start => HttpMethod::Post,
        Operation::Get | Operation::List | Operation::Revisions | Operation::Snapshot => {
            HttpMethod::Get
        }
        Operation::Patch => HttpMethod::Patch,
        Operation::Tombstone => HttpMethod::Delete,
        Operation::Reference => unreachable!("a fixture step never names a reference grant"),
    }
}

fn sha256(bytes: &[u8]) -> String {
    encoded_sha256(Sha256::digest(bytes).as_slice())
}

fn encoded_sha256(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(71);
    result.push_str("sha256:");
    for byte in bytes {
        result.push(char::from(HEX[usize::from(byte >> 4)]));
        result.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    result
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
    )]
    use super::*;

    use crate::compiler::module_digest;
    use crate::package::{
        load_package, prepare_package, prepare_package_with_project_assets, PackageBuildRequest,
        PackageLoadContext, PackageMigrationPlanInput, PackageModuleSource, PackageSourceFile,
    };

    #[tokio::test]
    async fn proposal_wait_deadline_covers_delayed_get_and_body_independently() {
        struct PendingBody;
        impl futures_core::Stream for PendingBody {
            type Item = Result<axum::body::Bytes, std::convert::Infallible>;

            fn poll_next(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Self::Item>> {
                std::task::Poll::Pending
            }
        }

        for (path, app) in [
            (
                "/get",
                Router::new().route(
                    "/get",
                    axum::routing::get(std::future::pending::<Response<Body>>),
                ),
            ),
            (
                "/body",
                Router::new().route(
                    "/body",
                    axum::routing::get(|| async { Body::from_stream(PendingBody) }),
                ),
            ),
        ] {
            let mut app = app;
            let request = Request::get(path).body(Body::empty()).unwrap();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(20);
            let fields = Map::from_iter([("state".to_owned(), json!("applied"))]);
            let result = run_proposal_wait_step(
                deadline,
                1,
                read_proposal_wait_response(&mut app, request, 200, &fields),
            )
            .await;
            assert!(
                matches!(
                    result,
                    Err(FixtureError::ProposalWaitTimedOut { wait_seconds: 1 })
                ),
                "{path} must report the step deadline"
            );
        }
    }

    #[test]
    fn fixture_refusals_distinguish_missing_claim_from_refused_credential() {
        assert_eq!(
            fixture_verification_error(registry_platform_oidc::OidcError::IdentityOnly),
            FixtureError::AuthenticationActorKindMissing
        );
        // Every verification refusal that describes the token itself is a
        // refused credential, as the runtime authenticator treats it.
        for error in [
            registry_platform_oidc::OidcError::IssuerMismatch {
                expected: "issuer-canary-expected".to_owned(),
                actual: "issuer-canary-actual".to_owned(),
            },
            registry_platform_oidc::OidcError::MalformedToken,
            registry_platform_oidc::OidcError::AlgorithmNotAllowed,
            registry_platform_oidc::OidcError::TokenTypeNotAllowed,
            registry_platform_oidc::OidcError::MissingKid,
            registry_platform_oidc::OidcError::KidTooLong,
            registry_platform_oidc::OidcError::UnknownKid,
            registry_platform_oidc::OidcError::TokenExpired,
            registry_platform_oidc::OidcError::TokenNotYetValid,
            registry_platform_oidc::OidcError::AudienceMismatch,
            registry_platform_oidc::OidcError::SignatureInvalid,
            registry_platform_oidc::OidcError::InvalidToken,
            registry_platform_oidc::OidcError::InvalidTimeClaims,
            registry_platform_oidc::OidcError::ClientNotAllowed,
            registry_platform_oidc::OidcError::AssertionIssuerNotAllowed,
            registry_platform_oidc::OidcError::DelegationNotAccepted,
        ] {
            assert_eq!(
                fixture_verification_error(error),
                FixtureError::AuthenticationCredentialRefused
            );
        }
        // A key source or configuration failure is not the credential's fault.
        for error in [
            registry_platform_oidc::OidcError::HttpStatus(503),
            registry_platform_oidc::OidcError::InvalidUrl,
            registry_platform_oidc::OidcError::Parse,
            registry_platform_oidc::OidcError::InvalidJwk,
            registry_platform_oidc::OidcError::EmptyKeySet,
            registry_platform_oidc::OidcError::MissingIssuer,
        ] {
            assert_eq!(
                fixture_verification_error(error),
                FixtureError::RequestConstructionRefused
            );
        }
        // The runtime authenticator erases why verification refused a token:
        // an unknown key, a bad signature, a wrong issuer, and an expired
        // token are one refusal, so the message must be true of each.
        assert_eq!(
            fixture_authentication_error(crate::auth::AuthenticationError::VerificationRefused),
            FixtureError::AuthenticationCredentialRefused
        );
        let message = FixtureError::AuthenticationCredentialRefused.to_string();
        for cause in [
            "signing key",
            "signature",
            "issuer",
            "audience",
            "validity period",
            "client",
        ] {
            assert!(message.contains(cause), "{message}");
        }
        assert!(!message.contains("unknown"), "{message}");
        for error in [
            FixtureError::AuthenticationActorKindMissing,
            FixtureError::AuthenticationCredentialRefused,
        ] {
            let rendered = format!("{error:?}: {error}");
            assert!(!rendered.contains("claim-canary-value"));
            assert!(!rendered.contains("key-canary-value"));
        }
    }

    async fn rendered_status_mismatch(status: u16, body: Value) -> String {
        let response = Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/problem+json")
            .body(Body::from(body.to_string()))
            .expect("problem response");
        let (problem_code, problem_detail) = response_problem(response).await;
        FixtureError::ResponseStatusMismatch {
            expected: 200,
            actual: status,
            problem_code,
            problem_detail,
        }
        .to_string()
    }

    #[tokio::test]
    async fn status_mismatch_names_a_recognized_problem_and_its_fixed_detail() {
        assert_eq!(
            rendered_status_mismatch(
                412,
                json!({
                    "code": "precondition.failed",
                    "detail": "The mutation precondition failed.",
                }),
            )
            .await,
            "expected HTTP 200, received HTTP 412; problem precondition.failed: The mutation precondition failed."
        );
        // A recognized code whose detail is not the contract's fixed text
        // keeps the code and drops the detail.
        assert_eq!(
            rendered_status_mismatch(
                412,
                json!({"code": "precondition.failed", "detail": "detail-canary-value"}),
            )
            .await,
            "expected HTTP 200, received HTTP 412; problem precondition.failed"
        );
    }

    #[tokio::test]
    async fn status_mismatch_never_repeats_an_authored_refusal_label() {
        // The `detail` of an action refusal is the project-authored label
        // (CFG-SEC-3); only its refusal code, a local identifier, is named.
        let rendered = rendered_status_mismatch(
            422,
            json!({
                "code": "action.refused",
                "detail": "authored-refusal-canary",
                "refusalCode": "household-closed",
            }),
        )
        .await;
        assert_eq!(
            rendered,
            "expected HTTP 200, received HTTP 422; problem action.refused: refusal code `household-closed`"
        );
        // A refusal code outside the local identifier grammar is not named.
        let rendered = rendered_status_mismatch(
            422,
            json!({
                "code": "action.refused",
                "detail": "authored-refusal-canary",
                "refusalCode": "Refusal.Code-Canary",
            }),
        )
        .await;
        assert_eq!(
            rendered,
            "expected HTTP 200, received HTTP 422; problem action.refused"
        );
    }

    #[tokio::test]
    async fn status_mismatch_names_nothing_from_an_unrecognized_body() {
        for (status, body) in [
            (
                418,
                json!({"code": "code-canary-value", "detail": "detail-canary-value"}),
            ),
            // A registered code under another status is not that problem.
            (
                500,
                json!({
                    "code": "precondition.failed",
                    "detail": "The mutation precondition failed.",
                }),
            ),
        ] {
            assert_eq!(
                rendered_status_mismatch(status, body).await,
                format!("expected HTTP 200, received HTTP {status}")
            );
        }
    }

    /// A request decoded the way the journeys reader decodes one: the shape
    /// first, then each HTTP body read from the authored value.
    #[test]
    fn retired_entity_lifecycle_syntax_is_rejected() {
        for operation in [
            "submit-request",
            "revise-request",
            "cancel-request",
            "apply-request",
            "approve-request",
            "reject-request",
            "request-revision",
        ] {
            assert!(action_from_json(json!({"type": operation})).is_err());
        }
    }

    #[test]
    fn retired_journey_record_type_key_has_rename_diagnostic() {
        let bytes = serde_json::to_vec(
            &json!({"apiVersion": JOURNEYS_API_VERSION, "kind": JOURNEYS_KIND,
            "journeys": [{"id": "read", "steps": [{"id": "read-record", "entity": "record",
                "accessProfile": "reader", "request": {"type": "get", "recordCapture": "record"},
                "expect": {"outcome": "success", "status": 200}}]}]}),
        )
        .unwrap();
        let report = match read_journey_document(&bytes) {
            Err(FixtureError::JourneyDocument(report)) => report,
            _ => panic!("expected a document refusal"),
        };
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.path == "/journeys/0/steps/0/entity")
            .expect("the retired Record type key has its own diagnostic");
        assert_eq!(diagnostic.code, "config.removed-key");
        assert!(diagnostic.suggested_action.contains("recordType"));
    }

    fn action_from_json(value: Value) -> Result<ActionSource, serde_json::Error> {
        let mut action: ActionSource = serde_json::from_value(value.clone())?;
        action.fill_bodies(&|pointer| value.pointer(pointer).cloned());
        Ok(action)
    }

    #[test]
    fn fixture_import_is_a_bounded_success_operation() {
        let action = action_from_json(json!({
            "type": "import",
            "items": [{"code": "AA"}, {"code": "BB"}]
        }))
        .unwrap();
        assert!(matches!(&action, ActionSource::Import { items } if items[1]["code"] == "BB"));
        assert_eq!(action.operation(), Operation::Import);
        assert_eq!(action.route_id("country"), "records.country.import");
        let expectation = ExpectationSource {
            outcome: ExpectedOutcome::Success,
            status: 200,
            fields: Map::new(),
            count: None,
            members: None,
            problem_code: None,
            refusal_code: None,
            entity_id: None,
            field_id: None,
        };
        assert_eq!(
            validate_expectation(&expectation, Operation::Import, false, false,),
            Ok(())
        );
    }

    #[test]
    fn a_listed_refusal_pair_is_one_the_problem_contract_admits() {
        let codes = REFUSAL_PAIRS
            .iter()
            .map(|(_, code)| *code)
            .chain(ProblemCode::ALL.iter().map(|code| code.code()))
            .collect::<BTreeSet<_>>();
        for status in 400..600 {
            for code in &codes {
                assert_eq!(
                    REFUSAL_PAIRS.contains(&(status, *code)),
                    problem_contract(status, Some(code)).is_some(),
                    "{status} {code}"
                );
            }
        }
    }

    /// The code and pointer of a step refusal, wherever it was raised.
    fn refusal<T: std::fmt::Debug>(result: Result<T, FixtureError>) -> (&'static str, String) {
        let mut error = result.expect_err("the journeys are refused");
        while let FixtureError::StepFailed { error: cause, .. } = error {
            error = *cause;
        }
        let FixtureError::StepRefused(refusal) = error else {
            panic!("the refusal names its cause: {error:?}");
        };
        (refusal.code, refusal.pointer)
    }

    #[test]
    fn fixture_direct_claims_preserve_bounded_verified_claim_shapes() {
        for value in [json!("owner-a"), json!(["owner-a", "owner-b"])] {
            let source: DirectClaimSource = serde_json::from_value(value).unwrap();
            assert!(source.verified_value().is_ok());
        }
        for value in [
            json!(""),
            json!([]),
            json!([""]),
            json!(["x".repeat(MAX_BINDING_BYTES + 1)]),
        ] {
            let source: DirectClaimSource = serde_json::from_value(value).unwrap();
            assert!(source.verified_value().is_err());
        }
        for value in [json!(["owner-a", 1]), json!({"owner":"owner-a"})] {
            assert!(serde_json::from_value::<DirectClaimSource>(value).is_err());
        }
    }

    #[test]
    fn fixed_optional_from_input_preflight_refuses_null_except_for_expected_invalid_requests() {
        let project = parse_project_yaml(include_bytes!(
            "../tests/fixtures/fixed-optional-action-input.yaml"
        ))
        .unwrap();
        let registry =
            compile_project_with_assets(&project, &[], &[], CompileProfile::Authoring).unwrap();
        let action = &registry.actions().actions[0];
        let input = Map::from_iter([("displayLabel".to_owned(), json!("A label"))]);
        assert!(validate_action_input_map(&input, action, &BTreeMap::new(), None, false).is_ok());
        let null = Map::from_iter([("displayLabel".to_owned(), Value::Null)]);
        assert_eq!(
            refusal(validate_action_input_map(
                &null,
                action,
                &BTreeMap::new(),
                None,
                false
            )),
            (
                "breg.journeys.input-value",
                "/request/input/displayLabel".to_owned()
            )
        );
        assert!(validate_action_input_map(&null, action, &BTreeMap::new(), None, true).is_ok());
    }

    #[test]
    fn journey_refusal_names_the_action_and_missing_required_input() {
        let project = parse_project_yaml(include_bytes!(
            "../tests/fixtures/fixed-optional-action-input.yaml"
        ))
        .unwrap();
        let registry =
            compile_project_with_assets(&project, &[], &[], CompileProfile::Authoring).unwrap();
        let mut action = registry.actions().actions[0].clone();
        action.inputs[0].required = true;

        assert_eq!(
            validate_action_input_map(&Map::new(), &action, &BTreeMap::new(), None, false),
            Err(refuse(
                "breg.journeys.input-missing",
                "/request/input/displayLabel",
                "the request does not send required input `displayLabel` for Action `create-entry`",
                "Add the input to the step's request, or make the Action input optional.",
            ))
        );
    }

    #[test]
    fn fixture_claim_sets_match_authenticated_values_exactly() {
        let profile: AccessProfileSource = serde_json::from_value(json!({
            "id": "registrar",
            "principalClaim": "registry_principal",
            "operations": ["get"],
            "rowBoundaries": [
                {"field": "owner", "claim": "allowed_owners", "operator": "in"},
                {"field": "district", "claim": "district", "operator": "equals"}
            ]
        }))
        .unwrap();
        let claims: ClaimsSource = serde_json::from_value(json!({
            "principal": "fixture-registrar",
            "scopes": ["registry:read"],
            "purpose": "case-management",
            "directClaims": {"allowed_owners": ["owner-b", "owner-a"], "district": "north"}
        }))
        .unwrap();
        let mapped = |owners: &[&str], include_district: bool| {
            let mut direct = BTreeMap::from([(
                "allowed_owners".to_owned(),
                VerifiedClaimValue::direct_string_set(owners.iter().copied()).unwrap(),
            )]);
            if include_district {
                direct.insert(
                    "district".to_owned(),
                    VerifiedClaimValue::direct_string("north").unwrap(),
                );
            }
            VerifiedRequestClaims::authenticated(
                "registry_principal",
                "fixture-registrar",
                claims.scope_set(),
                claims.purpose.clone(),
                direct,
            )
            .unwrap()
        };
        let exact = mapped(&["owner-a", "owner-b"], true);
        assert_eq!(
            assert_exact_claims(&claims, &profile, &exact, &claims.scope_set()),
            Ok(())
        );
        for mismatched in [
            mapped(&["owner-a"], true),
            mapped(&["owner-a", "owner-b", "owner-c"], true),
            mapped(&["owner-a", "owner-b"], false),
        ] {
            assert_eq!(
                refusal(assert_exact_claims(
                    &claims,
                    &profile,
                    &mismatched,
                    &claims.scope_set()
                )),
                (
                    "breg.journeys.credential-claims",
                    "/claims/directClaims".to_owned()
                )
            );
        }
        let mut undeclared = claims.clone();
        undeclared.direct_claims.remove("district");
        assert_eq!(
            refusal(assert_exact_claims(
                &undeclared,
                &profile,
                &exact,
                &claims.scope_set()
            )),
            (
                "breg.journeys.credential-claims",
                "/claims/directClaims".to_owned()
            )
        );
        for scope in ["registry:write", "openid"] {
            let mut widened_scopes = claims.scope_set();
            widened_scopes.insert(scope.to_owned());
            assert_eq!(
                refusal(assert_exact_claims(
                    &claims,
                    &profile,
                    &exact,
                    &widened_scopes
                )),
                (
                    "breg.journeys.credential-claims",
                    "/claims/scopes".to_owned()
                )
            );
        }
    }

    #[test]
    fn fixture_claims_admit_a_delegated_actor_only_on_an_agent_profile() {
        let profile = |actor_kind: Value| -> AccessProfileSource {
            let mut profile = json!({
                "id": "citizen",
                "principalClaim": "sub",
                "operations": ["get"],
                "rowBoundaries": []
            });
            if !actor_kind.is_null() {
                profile["actorKind"] = actor_kind;
                profile["requesterClients"] = json!(["citizen-gateway"]);
            }
            serde_json::from_value(profile).unwrap()
        };
        let delegated = |actor_kind: Value| -> ClaimsSource {
            let mut claims = json!({
                "principal": "citizen-subject",
                "actorSubject": "00000000-0000-4000-8000-000000000001"
            });
            if !actor_kind.is_null() {
                claims["actorKind"] = actor_kind;
                claims["requesterClient"] = json!("citizen-gateway");
            }
            serde_json::from_value(claims).unwrap()
        };
        assert_eq!(
            validate_claims(
                &delegated(json!("agent")),
                &profile(json!("agent")),
                ExpectedOutcome::Success
            ),
            Ok(())
        );
        // A profile that declares no actorKind, or another kind, refuses a
        // token carrying `act` at runtime, so a journey cannot admit one.
        for kind in [Value::Null, json!("human"), json!("service")] {
            for outcome in [ExpectedOutcome::Success, ExpectedOutcome::Refusal] {
                assert_eq!(
                    refusal(validate_claims(
                        &delegated(kind.clone()),
                        &profile(kind.clone()),
                        outcome
                    )),
                    (
                        "breg.journeys.claims-actor-subject",
                        "/claims/actorSubject".to_owned()
                    ),
                    "a delegated actor on a {kind} profile was admitted"
                );
            }
        }
    }

    #[test]
    fn fixture_profile_scope_comparison_sets_aside_openid_scopes() {
        for (required, scopes, expected) in [
            (json!([]), json!(["openid", "profile"]), Ok(())),
            (
                json!(["fixture:write", "openid"]),
                json!(["openid", "profile", "fixture:write"]),
                Ok(()),
            ),
            (
                json!(["fixture:write", "openid"]),
                json!(["profile", "fixture:write"]),
                Err((
                    "breg.journeys.claims-scope-missing",
                    "/claims/scopes".to_owned(),
                )),
            ),
            (
                json!(["fixture:write"]),
                json!(["openid", "fixture:write"]),
                Ok(()),
            ),
            (
                json!(["fixture:write"]),
                json!(["openid", "fixture:write", "fixture:extra"]),
                Err((
                    "breg.journeys.claims-scope-unexpected",
                    "/claims/scopes/2".to_owned(),
                )),
            ),
            (
                json!(["fixture:write"]),
                json!(["openid"]),
                Err((
                    "breg.journeys.claims-scope-missing",
                    "/claims/scopes".to_owned(),
                )),
            ),
        ] {
            let profile = serde_json::from_value(json!({
                "id": "fixture",
                "principalClaim": "sub",
                "actorKind": "human",
                "operations": ["get"],
                "rowBoundaries": [],
                "requiredScopes": required
            }))
            .unwrap();
            let claims = serde_json::from_value(json!({
                "principal": "fixture-person",
                "actorKind": "human",
                "scopes": scopes
            }))
            .unwrap();
            let result = validate_claims(&claims, &profile, ExpectedOutcome::Success);
            match expected {
                Ok(()) => assert_eq!(result, Ok(())),
                Err(expected) => assert_eq!(refusal(result), expected),
            }
        }
    }

    #[test]
    fn fixture_claims_leave_reserved_consent_claims_to_the_verified_client() {
        let profile: AccessProfileSource = serde_json::from_value(json!({
            "id": "recipient-feed",
            "principalClaim": "registry_principal",
            "actorKind": "service",
            "requesterClients": ["wfp-scope"],
            "requiredScopes": ["consent:read"],
            "operations": ["list"],
            "rowBoundaries": [
                {"field": "recipient", "claim": "registry:recipients", "operator": "in"},
                {"field": "decision", "claim": "registry:consent-decisions:consent-decision", "operator": "in"}
            ]
        }))
        .unwrap();
        let claims: ClaimsSource = serde_json::from_value(json!({
            "principal": "fixture-recipient",
            "scopes": ["consent:read"],
            "actorKind": "service",
            "requesterClient": "wfp-scope"
        }))
        .unwrap();
        assert_eq!(
            validate_claims(&claims, &profile, ExpectedOutcome::Success),
            Ok(())
        );
        for reserved in [
            "registry:recipients",
            "registry:consent-decisions:consent-decision",
        ] {
            let mut supplied = claims.clone();
            supplied.direct_claims.insert(
                reserved.to_owned(),
                serde_json::from_value(json!(["wfp"])).unwrap(),
            );
            assert_eq!(
                refusal(validate_claims(
                    &supplied,
                    &profile,
                    ExpectedOutcome::Success
                )),
                (
                    "breg.journeys.claims-direct-unexpected",
                    "/claims/directClaims".to_owned()
                )
            );
        }
        let mapped = VerifiedRequestClaims::authenticated(
            "registry_principal",
            "fixture-recipient",
            claims.scope_set(),
            None,
            BTreeMap::new(),
        )
        .and_then(|mapped| {
            mapped.with_consent_claims(
                BTreeSet::from(["wfp".to_owned()]),
                &BTreeMap::from([(
                    "consent-decision".to_owned(),
                    BTreeSet::from(["given".to_owned(), "withdrawn".to_owned()]),
                )]),
            )
        })
        .unwrap();
        assert_eq!(
            assert_exact_claims(&claims, &profile, &mapped, &claims.scope_set()),
            Ok(())
        );
    }

    const PROJECT_TEMPLATE: &[u8] =
        include_bytes!("../tests/fixtures/fixture-tooling/project.yaml");
    const MODULE_SOURCE: &[u8] = include_bytes!("../tests/fixtures/fixture-tooling/module.yaml");
    const JOURNEY_SOURCE: &[u8] = include_bytes!("../tests/fixtures/fixture-tooling/journeys.yaml");
    const COMPILER_SOURCE_REVISION: &str = "fixture-project-source";
    const DIGEST_A: &str =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST_B: &str =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const RHAI_JOURNEYS: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: list-people
    steps:
      - id: list-people
        recordType: person
        accessProfile: person-operator
        claims: {principal: fixture-operator, purpose: person-maintenance, scopes: [people:write]}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;

    #[tokio::test]
    async fn fixture_test_receipt_is_deterministic_and_bound_to_the_exact_candidate() {
        let fixture = package_fixture(DIGEST_A);
        let suite = validate_fixture_journeys(JOURNEY_SOURCE, fixture.package.registry())
            .expect("strict suite validates");
        let execution = execution_facts(&fixture.package, DIGEST_A, 17);
        let candidate = validated_candidate(&fixture, &execution, &suite)
            .expect("verified package and database facts close the candidate");
        let successful = execute_scripted(&suite, &candidate, ScriptMode::Success)
            .await
            .expect("closed responses pass");

        let first = build_schema_test_receipt(&candidate, &suite, &successful)
            .expect("complete run builds receipt");
        let second = build_schema_test_receipt(&candidate, &suite, &successful)
            .expect("identical run facts build again");
        let bytes = first.canonical_bytes().expect("receipt canonicalizes");
        assert_eq!(bytes, second.canonical_bytes().expect("receipt repeats"));
        assert_eq!(first.successful_journey_ids(), ["widget-lifecycle"]);
        assert_eq!(
            revalidate_schema_test_receipt(&bytes, &candidate, &suite)
                .expect("exact receipt revalidates")
                .canonical_bytes()
                .expect("revalidated receipt canonicalizes"),
            bytes
        );
        assert_eq!(
            validate_schema_test_receipt_for_package(&bytes, &fixture.prepared, &suite)
                .expect("ordinary package-bound validator accepts the exact receipt")
                .canonical_bytes()
                .expect("validated receipt canonicalizes"),
            bytes
        );

        assert_candidate_build_substitutions_are_refused(&fixture, &suite, &execution);
        assert_receipt_substitutions_are_refused(&bytes, &candidate, &suite);
        assert_public_receipt_negatives(&bytes, &fixture, &suite);
        assert_closed_response_negatives(&suite, &candidate).await;
    }

    #[test]
    fn collection_member_expectations_require_distinct_prior_captures_of_the_target_type() {
        let fixture = package_fixture(DIGEST_A);
        let source = String::from_utf8(JOURNEY_SOURCE.to_vec()).unwrap();
        let member_expectation = "count: 1\n          members:\n            first-widget:\n              fields: {label: first, quantity: 1}";

        let count_only = source.replace(member_expectation, "count: 1");
        let count_only =
            validate_fixture_journeys(count_only.as_bytes(), fixture.package.registry())
                .expect("omitted members keeps count-only collection validation");
        assert!(count_only.journeys[0].steps[2].expect.members.is_none());

        let empty = source.replace(member_expectation, "count: 0\n          members: {}");
        let empty = validate_fixture_journeys(empty.as_bytes(), fixture.package.registry())
            .expect("an explicit empty member mapping expects no rows");
        assert!(empty.journeys[0].steps[2]
            .expect
            .members
            .as_ref()
            .is_some_and(BTreeMap::is_empty));

        for second_fields in ["{label: first, quantity: 1}", "{quantity: 1}"] {
            let duplicate = source.replace(
                member_expectation,
                &format!(
                    "count: 2\n          members:\n            first-widget:\n              fields: {{label: first, quantity: 1}}\n            first-widget:\n              fields: {second_fields}"
                ),
            );
            let Err(FixtureError::JourneyDocument(report)) =
                validate_fixture_journeys(duplicate.as_bytes(), fixture.package.registry())
            else {
                panic!("the shared reader must refuse a repeated member capture key");
            };
            assert!(report.diagnostics().iter().any(|diagnostic| {
                diagnostic.code == "yaml.duplicate-key"
                    && diagnostic.path == "/journeys/0/steps/2/expect/members/first-widget"
            }));
        }

        let missing = source.replace(
            "members:\n            first-widget:",
            "members:\n            missing-widget:",
        );
        assert_eq!(
            refusal(validate_fixture_journeys(
                missing.as_bytes(),
                fixture.package.registry()
            )),
            (
                "breg.journeys.capture-unknown",
                "/expect/members/missing-widget".to_owned()
            )
        );

        let wrong_operation = source.replacen(
            "fields: {jurisdiction: zone-a, label: first, note: initial, quantity: 1}",
            "fields: {jurisdiction: zone-a, label: first, note: initial, quantity: 1}\n          members: {}",
            1,
        );
        assert_eq!(
            refusal(validate_fixture_journeys(
                wrong_operation.as_bytes(),
                fixture.package.registry()
            )),
            (
                "breg.journeys.expectation-member",
                "/expect/members".to_owned()
            )
        );

        let selected_label = source
            .replace(
                "request: {type: list}",
                "request: {type: query, select: [label]}",
            )
            .replace(
                "fields: {label: first, quantity: 1}",
                "fields: {label: first}",
            );
        let selected_suite =
            validate_fixture_journeys(selected_label.as_bytes(), fixture.package.registry())
                .expect("member fields selected by a query validate");
        let identifier = uuid::Uuid::new_v4().to_string();
        let observations = BTreeMap::from([(
            "first-widget".to_owned(),
            Observation {
                kind: ObservationKind::Record {
                    record_id: identifier.clone(),
                    etag: "\"breg-selected\"".to_owned(),
                },
            },
        )]);
        let over_disclosed = json!({
            "items": [{
                "recordId": identifier,
                "revisionId": "1",
                "domainData": {"label": "first", "quantity": 1}
            }],
            "pageInfo": {"nextCursor": null},
            "meta": {
                "registryId": "fixture-registry",
                "datasetId": "fixture-registry",
                "recordTypeId": "widget"
            }
        });
        assert_eq!(
            assert_response_with_observations(
                &selected_suite.journeys[0].steps[2],
                StatusCode::OK,
                &over_disclosed,
                &observations,
            ),
            Err(FixtureError::ExpectationMismatch)
        );
        let paged = json!({
            "items": [{
                "recordId": identifier,
                "revisionId": "1",
                "domainData": {"label": "first"}
            }],
            "pageInfo": {"nextCursor": "another-page"},
            "meta": {
                "registryId": "fixture-registry",
                "datasetId": "fixture-registry",
                "recordTypeId": "widget"
            }
        });
        assert_eq!(
            assert_response_with_observations(
                &selected_suite.journeys[0].steps[2],
                StatusCode::OK,
                &paged,
                &observations,
            ),
            Err(FixtureError::ExpectationMismatch)
        );

        let unselected_quantity = source.replace(
            "request: {type: list}",
            "request: {type: query, select: [label]}",
        );
        assert_eq!(
            refusal(validate_fixture_journeys(
                unselected_quantity.as_bytes(),
                fixture.package.registry()
            )),
            (
                "breg.journeys.expected-field-not-readable",
                "/expect/members/first-widget/fields/quantity".to_owned()
            )
        );
    }

    #[test]
    fn a_validated_journey_retains_its_exact_named_actor() {
        let fixture = package_fixture(DIGEST_A);
        let source = std::str::from_utf8(JOURNEY_SOURCE).unwrap().replace(
            "id: create-widget",
            "id: create-widget\n        actor: permit-clerk",
        );
        let suite = validate_fixture_journeys(source.as_bytes(), fixture.package.registry())
            .expect("the actor is a valid local identifier");
        let (_, step, _, actor) = suite.actor_steps().next().unwrap();
        assert_eq!(step, "create-widget");
        assert_eq!(actor, Some("permit-clerk"));
        assert_eq!(
            journey_step_profiles(source.as_bytes()).unwrap()[0]
                .actor
                .as_deref(),
            Some("permit-clerk")
        );
    }

    #[test]
    fn schema_test_credentials_require_exact_tuple_and_authorization_mode_preflight() {
        let fixture = package_fixture(DIGEST_A);
        let suite = validate_fixture_journeys(JOURNEY_SOURCE, fixture.package.registry())
            .expect("strict suite validates");
        let exact = || protected_credential_bindings(&suite);
        SchemaTestCredentialBindings::new(&suite, exact())
            .expect("one bearer binding per protected step passes pure preflight");

        let mut missing = exact();
        missing.pop();
        assert_eq!(
            SchemaTestCredentialBindings::new(&suite, missing).unwrap_err(),
            FixtureError::RequestConstructionRefused
        );

        let mut extra = exact();
        extra.push(SchemaTestCredentialBinding::bearer(
            "widget-lifecycle",
            "undeclared-step",
            Zeroizing::new("opaque.extra.token".to_owned()),
        ));
        assert_eq!(
            SchemaTestCredentialBindings::new(&suite, extra).unwrap_err(),
            FixtureError::RequestConstructionRefused
        );

        let mut duplicate = exact();
        duplicate.pop();
        duplicate.push(SchemaTestCredentialBinding::bearer(
            "widget-lifecycle",
            "create-widget",
            Zeroizing::new("opaque.duplicate.token".to_owned()),
        ));
        assert_eq!(
            SchemaTestCredentialBindings::new(&suite, duplicate).unwrap_err(),
            FixtureError::RequestConstructionRefused
        );

        let mut missing_bearer = exact();
        missing_bearer.remove(0);
        assert_eq!(
            SchemaTestCredentialBindings::new(&suite, missing_bearer).unwrap_err(),
            FixtureError::RequestConstructionRefused
        );

        for token in [
            "",
            "contains a space",
            "has/slash",
            "singlecomponent",
            "two.parts",
            "too.many.parts.here",
            ".leading.parts",
            "trailing.parts.",
        ] {
            let mut malformed = exact();
            malformed[0] = SchemaTestCredentialBinding::bearer(
                "widget-lifecycle",
                "create-widget",
                Zeroizing::new(token.to_owned()),
            );
            let error = SchemaTestCredentialBindings::new(&suite, malformed).unwrap_err();
            assert_eq!(error, FixtureError::RequestConstructionRefused);
            if !token.is_empty() {
                assert!(!format!("{error:?}").contains(token));
            }
        }
        let mut oversized = exact();
        oversized[0] = SchemaTestCredentialBinding::bearer(
            "widget-lifecycle",
            "create-widget",
            Zeroizing::new(format!("{}.b.c", "a".repeat(MAX_BEARER_TOKEN_BYTES))),
        );
        assert_eq!(
            SchemaTestCredentialBindings::new(&suite, oversized).unwrap_err(),
            FixtureError::RequestConstructionRefused
        );
        let secret = "secret.canary.token";
        let debug = format!(
            "{:?}",
            SchemaTestCredentialBinding::bearer(
                "widget-lifecycle",
                "create-widget",
                Zeroizing::new(secret.to_owned()),
            )
        );
        assert!(!debug.contains(secret));
    }

    #[test]
    fn schema_test_receipt_binds_the_exact_project_source_without_granting_authority() {
        let prepared = production_prepared_package("fixture-project-source");
        let suite = validate_fixture_journeys(JOURNEY_SOURCE, prepared.registry())
            .expect("Production journey suite validates");
        let (candidate, _) = derive_prepared_schema_test_candidate(&prepared, &suite, 17)
            .expect("unsigned candidate derives without activation authority");
        let bytes = receipt_for_candidate(&candidate, &suite)
            .canonical_bytes()
            .expect("receipt canonicalizes");
        validate_schema_test_receipt_for_package(&bytes, &prepared, &suite)
            .expect("exact unsigned candidate revalidates its receipt");

        let changed_source = production_prepared_package("fixture-project-source-two");
        assert_eq!(
            validate_schema_test_receipt_for_package(&bytes, &changed_source, &suite),
            Err(FixtureError::ReceiptBindingRefused)
        );
    }

    fn native_rhai_fixture_project() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
            "project":{"id":"planner-fixture","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://fixture.example.test"},
            "package":{"sourceRevision":"fixture-project-source"},
            "datasets":{"people": {}},
            "recordTypes":{"person": {"primaryDataset":"people","route":"people","mutationMode":"mutable",
                "fields":[{"id":"name","type":"string","maximumLength":80,"required":true,"classification":"internal"}]}},
            "actionPlans":{"person-plan": {"runtime":"rhai","source":"scripts/person-name-change.rhai","entrypoint":"plan","abi":"registry.action-plan/v1"}},
            "actions":{"rename-person": {"execution":{"mode":"immediate"},
                "inputs":[{"id":"person","type":"reference","target":"person","required":true,"classification":"internal"},
                    {"id":"name","type":"string","maximumLength":80,"required":true,"classification":"internal"}],
                "plan":{"type":"scripted","actionPlan":"person-plan","inputs":["person","name"],
                    "writes":[{"id":"person","target":{"fromInput":"person"},"operation":"patch","fields":["name"]}]}}},
            "accessProfiles":{"person-operator": {"principalClaim":"principal","requiredScopes":["people:write"],"requiredPurposes":["person-maintenance"],
                "permissions":{"records":[{"recordType":"person","operations":["get","list"],"readableFields":["name"],"rowBoundaries":"unrestricted"}],
                    "actions":[{"action":"rename-person","operations":["invoke"],"targets":[{"recordType":"person","rowBoundaries":"unrestricted"}],"results":["person"]}]}}}
        })).unwrap()
    }

    const NATIVE_RHAI_FIXTURE_SCRIPT: &[u8] =
        br#"fn plan(ctx) { #{effects:[#{id:"person",set:#{name:ctx.inputs.name}}]} }"#;

    #[test]
    fn project_rhai_asset_survives_prepared_and_verified_schema_test_rederivation() {
        let project = native_rhai_fixture_project();
        let script = NATIVE_RHAI_FIXTURE_SCRIPT.to_vec();
        let prepared = prepare_package_with_project_assets(
            PackageBuildRequest {
                from_package_digest: None,
                compiler_source_revision: COMPILER_SOURCE_REVISION.to_owned(),
                schema_fingerprint: DIGEST_A.to_owned(),
                project: PackageSourceFile {
                    path: "source/registry.yaml".to_owned(),
                    bytes: project.clone(),
                },
                modules: Vec::new(),
                fixture_journeys: PackageSourceFile {
                    path: FIXTURE_JOURNEYS_PATH.to_owned(),
                    bytes: RHAI_JOURNEYS.to_vec(),
                },
                migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
            },
            vec![PackageSourceFile {
                path: "scripts/person-name-change.rhai".to_owned(),
                bytes: script.clone(),
            }],
        )
        .expect("planner package prepares");
        let suite = validate_fixture_journeys(RHAI_JOURNEYS, prepared.registry())
            .expect("planner journey suite validates");
        let (prepared_candidate, prepared_registry) =
            derive_prepared_schema_test_candidate(&prepared, &suite, 17)
                .expect("prepared package rederives its project planner asset");
        assert_eq!(prepared_registry, *prepared.registry());

        let migration_plan = prepared.file_bytes()["database/migration-plan.json"].clone();
        let temporary = tempfile::tempdir().expect("temporary root creates");
        let package_root = temporary
            .path()
            .canonicalize()
            .expect("temporary root canonicalizes")
            .join("package");
        prepared
            .publish_to_directory(&package_root)
            .expect("planner package publishes");
        let package = load_package(
            &package_root,
            &PackageLoadContext {
                posture: registry_platform_config::Posture::Development,
            },
        )
        .expect("planner package verifies");
        let project_assets = [FixtureProjectAssetSource {
            path: "scripts/person-name-change.rhai",
            bytes: &script,
        }];
        let sources = SchemaTestSources {
            project: FixtureSourceFile {
                path: "source/registry.yaml",
                bytes: &project,
            },
            project_assets: &project_assets,
            modules: &[],
            migration_plan: FixtureSourceFile {
                path: "database/migration-plan.json",
                bytes: &migration_plan,
            },
        };
        let execution = execution_facts(&package, DIGEST_A, 17);
        let verified_candidate =
            validate_schema_test_candidate(&package, &sources, &execution, &suite)
                .expect("verified package binds the exact project planner asset");
        assert_eq!(
            verified_candidate.source_closure_sha256,
            prepared_candidate.source_closure_sha256
        );

        let changed_script = [script.as_slice(), b"\n// changed\n"].concat();
        let changed_assets = [FixtureProjectAssetSource {
            path: "scripts/person-name-change.rhai",
            bytes: &changed_script,
        }];
        let changed_sources = SchemaTestSources {
            project_assets: &changed_assets,
            ..sources
        };
        assert!(matches!(
            validate_schema_test_candidate(&package, &changed_sources, &execution, &suite),
            Err(FixtureError::CandidateBindingRefused)
        ));
    }

    fn remove_nulls(value: &mut Value) {
        match value {
            Value::Object(members) => {
                members.retain(|_, member| !member.is_null());
                members.values_mut().for_each(remove_nulls);
            }
            Value::Array(items) => items.iter_mut().for_each(remove_nulls),
            _ => {}
        }
    }

    #[test]
    fn evidence_contract_assets_survive_prepared_and_verified_schema_test_rederivation() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/acceptance/farmer-landholding-evidence");
        let mut source = crate::contract::parse_project_yaml(
            &std::fs::read(root.join("registry.yaml")).unwrap(),
        )
        .unwrap();
        let identity = source.package.as_mut().unwrap();
        identity.source_revision = "fixture-project-source".into();
        // The serialized source writes an absent optional member as null,
        // which an authored file never carries; the package build reads the
        // source as authored.
        let mut project = serde_json::to_value(&source).unwrap();
        remove_nulls(&mut project);
        let project = serde_json::to_vec(&project).unwrap();
        let assets = source
            .evidence_providers
            .iter()
            .map(|provider| provider.contracts.clone())
            .chain(
                source
                    .functions
                    .iter()
                    .map(|function| function.source.clone()),
            )
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|path| PackageSourceFile {
                bytes: std::fs::read(root.join(&path)).unwrap(),
                path,
            })
            .collect::<Vec<_>>();
        let journeys = std::fs::read(root.join("tests/journeys.yaml")).unwrap();
        let prepared = prepare_package_with_project_assets(
            PackageBuildRequest {
                from_package_digest: None,
                compiler_source_revision: COMPILER_SOURCE_REVISION.into(),
                schema_fingerprint: DIGEST_A.into(),
                project: PackageSourceFile {
                    path: "source/registry.yaml".into(),
                    bytes: project.clone(),
                },
                modules: Vec::new(),
                fixture_journeys: PackageSourceFile {
                    path: FIXTURE_JOURNEYS_PATH.into(),
                    bytes: journeys.clone(),
                },
                migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
            },
            assets.clone(),
        )
        .unwrap();
        let suite = validate_fixture_journeys(&journeys, prepared.registry()).unwrap();
        let (candidate, registry) =
            derive_prepared_schema_test_candidate(&prepared, &suite, 17).unwrap();
        assert_eq!(registry, *prepared.registry());
        let migration_plan = prepared.file_bytes()["database/migration-plan.json"].clone();
        let temp = tempfile::tempdir().unwrap();
        let package_root = temp.path().canonicalize().unwrap().join("package");
        prepared.publish_to_directory(&package_root).unwrap();
        let package = load_package(
            &package_root,
            &PackageLoadContext {
                posture: registry_platform_config::Posture::Development,
            },
        )
        .unwrap();
        let captured = assets
            .iter()
            .map(|asset| FixtureProjectAssetSource {
                path: &asset.path,
                bytes: &asset.bytes,
            })
            .collect::<Vec<_>>();
        let sources = SchemaTestSources {
            project: FixtureSourceFile {
                path: "source/registry.yaml",
                bytes: &project,
            },
            project_assets: &captured,
            modules: &[],
            migration_plan: FixtureSourceFile {
                path: "database/migration-plan.json",
                bytes: &migration_plan,
            },
        };
        let execution = execution_facts(&package, DIGEST_A, 17);
        let verified =
            validate_schema_test_candidate(&package, &sources, &execution, &suite).unwrap();
        assert_eq!(
            verified.source_closure_sha256,
            candidate.source_closure_sha256
        );
        let mut changed = assets
            .iter()
            .map(|asset| FixtureProjectAssetSource {
                path: &asset.path,
                bytes: &asset.bytes,
            })
            .collect::<Vec<_>>();
        let contract = changed
            .iter_mut()
            .find(|asset| asset.path.ends_with(".json"))
            .unwrap();
        contract.bytes = b"{}";
        let substituted = SchemaTestSources {
            project_assets: &changed,
            ..sources
        };
        assert!(matches!(
            validate_schema_test_candidate(&package, &substituted, &execution, &suite),
            Err(FixtureError::CandidateBindingRefused)
        ));
    }

    #[test]
    fn module_rhai_asset_role_survives_prepared_schema_test_rederivation() {
        let authored_project = native_rhai_fixture_project();
        let script = NATIVE_RHAI_FIXTURE_SCRIPT.to_vec();
        let mut project_value: Value =
            serde_norway::from_slice(&authored_project).expect("planner project converts");
        let entities = project_value
            .as_object_mut()
            .and_then(|project| project.remove("recordTypes"))
            .expect("planner project has entities");
        let module_value = json!({
            "apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule",
            "id": "person-module",
            "version": "0.1.0",
            "recordTypes": entities,
            "actionPlans": project_value.as_object_mut().unwrap().remove("actionPlans").unwrap(),
        });
        let module_bytes = serde_json::to_vec(&module_value).expect("module serializes");
        let module = parse_module_yaml(&module_bytes).expect("planner module parses");
        let compiler_asset = ModuleAssetSource {
            module: Some("person-module".to_owned()),
            path: "scripts/person-name-change.rhai".to_owned(),
            bytes: script.clone(),
        };
        let digest = module_digest_with_assets(&module, &[compiler_asset]);
        project_value["modules"] = json!({"person-module": {"version": "0.1.0",
            "digest": digest,
        }});
        let project = serde_json::to_vec(&project_value).expect("shell project serializes");
        let prepared = prepare_package(PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: COMPILER_SOURCE_REVISION.to_owned(),
            schema_fingerprint: DIGEST_A.to_owned(),
            project: PackageSourceFile {
                path: "source/registry.yaml".to_owned(),
                bytes: project,
            },
            modules: vec![PackageModuleSource {
                id: "person-module".to_owned(),
                path: "source/modules/person-module/module.yaml".to_owned(),
                bytes: module_bytes,
                assets: vec![PackageSourceFile {
                    path: "scripts/person-name-change.rhai".to_owned(),
                    bytes: script,
                }],
            }],
            fixture_journeys: PackageSourceFile {
                path: FIXTURE_JOURNEYS_PATH.to_owned(),
                bytes: RHAI_JOURNEYS.to_vec(),
            },
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        })
        .expect("module planner package prepares");
        assert!(prepared.manifest().files.iter().any(|file| {
            file.path == "source/modules/person-module/scripts/person-name-change.rhai"
                && file.role == PackageFileRole::SourceModulePlannerScript
        }));
        let suite = validate_fixture_journeys(RHAI_JOURNEYS, prepared.registry())
            .expect("module planner journey suite validates");
        let (_, rederived) = derive_prepared_schema_test_candidate(&prepared, &suite, 17)
            .expect("schema test rederives the exact module planner asset");
        assert_eq!(rederived, *prepared.registry());
    }

    fn protected_credential_bindings(
        suite: &ValidatedFixtureJourneys,
    ) -> Vec<SchemaTestCredentialBinding> {
        suite
            .journeys
            .iter()
            .flat_map(|journey| {
                journey.steps.iter().map(move |step| {
                    SchemaTestCredentialBinding::bearer(
                        journey.id.clone(),
                        step.id.clone(),
                        Zeroizing::new("opaque.fixture.token".to_owned()),
                    )
                })
            })
            .collect()
    }

    fn assert_public_receipt_negatives(
        bytes: &[u8],
        fixture: &PackageFixture,
        suite: &ValidatedFixtureJourneys,
    ) {
        let noncanonical = [bytes, b"\n"].concat();
        assert_eq!(
            receipt_document_codes(validate_schema_test_receipt_for_package(
                &noncanonical,
                &fixture.prepared,
                suite
            )),
            [("breg.receipt.not-canonical".to_owned(), String::new())]
        );

        let mut unknown: Value = serde_json::from_slice(bytes).expect("receipt parses");
        unknown["unknownAuthority"] = json!(true);
        let unknown = canonicalize_json(&unknown).expect("unknown receipt canonicalizes");
        assert_eq!(
            receipt_document_codes(validate_schema_test_receipt_for_package(
                &unknown,
                &fixture.prepared,
                suite
            )),
            [(
                "config.unknown-key".to_owned(),
                "/unknownAuthority".to_owned()
            )]
        );
        assert_eq!(
            receipt_document_codes(validate_schema_test_receipt_for_package(
                &vec![b'x'; MAX_RECEIPT_BYTES + 1],
                &fixture.prepared,
                suite,
            )),
            [("breg.receipt.too-large".to_owned(), String::new())]
        );
        for (field, replacement, code) in [
            (
                "apiVersion",
                json!("registry.invalid/v2"),
                "config.unsupported-api-version",
            ),
            ("kind", json!("ActivationApproval"), "config.wrong-kind"),
        ] {
            let mut changed: Value = serde_json::from_slice(bytes).expect("receipt parses");
            changed[field] = replacement;
            let changed = canonicalize_json(&changed).expect("changed receipt canonicalizes");
            assert_eq!(
                receipt_document_codes(validate_schema_test_receipt_for_package(
                    &changed,
                    &fixture.prepared,
                    suite
                )),
                [(code.to_owned(), format!("/{field}"))]
            );
        }

        let changed_journey_bytes = [JOURNEY_SOURCE, b"\n# reviewed change\n"].concat();
        let changed_suite =
            validate_fixture_journeys(&changed_journey_bytes, fixture.package.registry())
                .expect("semantically equivalent changed journey validates");
        assert_eq!(
            validate_schema_test_receipt_for_package(bytes, &fixture.prepared, &changed_suite),
            Err(FixtureError::CandidateBindingRefused)
        );

        let rehashed_substitution = package_fixture_with_journeys(DIGEST_A, &changed_journey_bytes);
        assert_eq!(
            validate_schema_test_receipt_for_package(bytes, &rehashed_substitution.prepared, suite,),
            Err(FixtureError::CandidateBindingRefused)
        );

        let changed_fingerprint = package_fixture(DIGEST_B);
        assert_eq!(
            validate_schema_test_receipt_for_package(bytes, &changed_fingerprint.prepared, suite),
            Err(FixtureError::ReceiptBindingRefused)
        );

        for (field, replacement) in [
            ("registryRevision", json!(DIGEST_B)),
            ("projectSourceRevision", json!("another-source")),
            ("compilerSourceRevision", json!("another-compiler")),
            ("sourceClosureSha256", json!(DIGEST_B)),
            ("migrationPlanSha256", json!(DIGEST_B)),
            ("targetManagedSchemaFingerprint", json!(DIGEST_B)),
            ("priorPackageDigest", json!(DIGEST_B)),
            ("successfulJourneyIds", json!(["another-journey"])),
            ("journeyFileSha256", json!(DIGEST_B)),
        ] {
            let mut changed: Value = serde_json::from_slice(bytes).expect("receipt parses");
            changed[field] = replacement;
            let changed = canonicalize_json(&changed).expect("changed receipt canonicalizes");
            assert!(matches!(
                validate_schema_test_receipt_for_package(&changed, &fixture.prepared, suite),
                Err(FixtureError::ReceiptBindingRefused)
            ));
        }

        for major in [16, 19] {
            let mut unsupported: Value = serde_json::from_slice(bytes).expect("receipt parses");
            unsupported["postgresMajor"] = json!(major);
            let unsupported =
                canonicalize_json(&unsupported).expect("changed receipt canonicalizes");
            let Err(FixtureError::ReceiptDocument(report)) =
                validate_schema_test_receipt_for_package(&unsupported, &fixture.prepared, suite)
            else {
                panic!("unsupported PostgreSQL major {major} is refused by the reader");
            };
            let found: Vec<_> = report
                .diagnostics()
                .iter()
                .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
                .collect();
            assert_eq!(
                found,
                [("config.out-of-range", "/postgresMajor")],
                "PostgreSQL major {major}"
            );
        }
    }

    fn assert_candidate_build_substitutions_are_refused(
        fixture: &PackageFixture,
        suite: &ValidatedFixtureJourneys,
        execution: &SchemaTestExecutionFacts,
    ) {
        let changed_project = [fixture.project.as_slice(), b"\n"].concat();
        let modules = [FixtureModuleSource {
            id: "fixture-core",
            path: "sources/modules/fixture-core.yaml",
            bytes: &fixture.module,
            assets: &[],
        }];
        let changed_project_sources = SchemaTestSources {
            project: FixtureSourceFile {
                path: "sources/project.yaml",
                bytes: &changed_project,
            },
            project_assets: &[],
            modules: &modules,
            migration_plan: FixtureSourceFile {
                path: "database/migration-plan.json",
                bytes: &fixture.migration_plan,
            },
        };
        assert!(matches!(
            validate_schema_test_candidate(
                &fixture.package,
                &changed_project_sources,
                execution,
                suite,
            ),
            Err(FixtureError::CandidateBindingRefused)
        ));

        let changed_module = [fixture.module.as_slice(), b"\n"].concat();
        let changed_modules = [FixtureModuleSource {
            id: "fixture-core",
            path: "sources/modules/fixture-core.yaml",
            bytes: &changed_module,
            assets: &[],
        }];
        let changed_module_sources = SchemaTestSources {
            project: FixtureSourceFile {
                path: "sources/project.yaml",
                bytes: &fixture.project,
            },
            project_assets: &[],
            modules: &changed_modules,
            migration_plan: FixtureSourceFile {
                path: "database/migration-plan.json",
                bytes: &fixture.migration_plan,
            },
        };
        assert!(matches!(
            validate_schema_test_candidate(
                &fixture.package,
                &changed_module_sources,
                execution,
                suite,
            ),
            Err(FixtureError::CandidateBindingRefused)
        ));

        let changed_digest_project = String::from_utf8(fixture.project.clone())
            .expect("fixture is UTF-8")
            .replacen(
                &module_digest(&parse_module_yaml(&fixture.module).unwrap()),
                DIGEST_B,
                1,
            )
            .into_bytes();
        let changed_digest_sources = SchemaTestSources {
            project: FixtureSourceFile {
                path: "sources/project.yaml",
                bytes: &changed_digest_project,
            },
            project_assets: &[],
            modules: &modules,
            migration_plan: FixtureSourceFile {
                path: "database/migration-plan.json",
                bytes: &fixture.migration_plan,
            },
        };
        assert!(matches!(
            validate_schema_test_candidate(
                &fixture.package,
                &changed_digest_sources,
                execution,
                suite,
            ),
            Err(FixtureError::CandidateBindingRefused)
        ));

        let changed_package = package_fixture(DIGEST_B);
        assert!(matches!(
            validated_candidate(&changed_package, execution, suite),
            Err(FixtureError::CandidateBindingRefused)
        ));

        let changed_plan = [fixture.migration_plan.as_slice(), b"\n"].concat();
        let changed_plan_sources = SchemaTestSources {
            project: FixtureSourceFile {
                path: "sources/project.yaml",
                bytes: &fixture.project,
            },
            project_assets: &[],
            modules: &modules,
            migration_plan: FixtureSourceFile {
                path: "database/migration-plan.json",
                bytes: &changed_plan,
            },
        };
        assert!(matches!(
            validate_schema_test_candidate(
                &fixture.package,
                &changed_plan_sources,
                execution,
                suite,
            ),
            Err(FixtureError::CandidateBindingRefused)
        ));

        for changed_execution in [
            SchemaTestExecutionFacts {
                schema_fingerprint: DIGEST_B.to_owned(),
                ..execution.clone()
            },
            SchemaTestExecutionFacts {
                package_id: "other-registry".to_owned(),
                ..execution.clone()
            },
            SchemaTestExecutionFacts {
                package_digest: DIGEST_B.to_owned(),
                ..execution.clone()
            },
            SchemaTestExecutionFacts {
                maintenance_status: "maintenance".to_owned(),
                ..execution.clone()
            },
        ] {
            assert!(matches!(
                validated_candidate(fixture, &changed_execution, suite),
                Err(FixtureError::CandidateBindingRefused)
            ));
        }
    }

    fn assert_receipt_substitutions_are_refused(
        bytes: &[u8],
        candidate: &ValidatedSchemaTestCandidate,
        suite: &ValidatedFixtureJourneys,
    ) {
        for (field, replacement) in [
            ("sourceClosureSha256", json!(DIGEST_B)),
            ("journeyFileSha256", json!(DIGEST_B)),
            ("targetManagedSchemaFingerprint", json!(DIGEST_B)),
            ("registryRevision", json!(DIGEST_B)),
            ("priorPackageDigest", json!(DIGEST_B)),
            ("postgresMajor", json!(18)),
            ("projectSourceRevision", json!("substituted")),
            ("compilerSourceRevision", json!("substituted")),
            ("migrationPlanSha256", json!(DIGEST_B)),
        ] {
            let mut value: Value = serde_json::from_slice(bytes).expect("receipt JSON parses");
            value[field] = replacement;
            let changed = canonicalize_json(&value).expect("changed receipt canonicalizes");
            assert_eq!(
                revalidate_schema_test_receipt(&changed, candidate, suite),
                Err(FixtureError::ReceiptBindingRefused)
            );
        }
        // A receipt is environment neutral: a deployment or signing binding
        // is not part of its shape.
        for (field, value) in [
            ("environment", json!("staging")),
            ("instanceId", json!("fixture-instance")),
            ("databaseId", json!("fixture-database")),
            ("sequence", json!(1)),
            ("candidatePackageRevision", json!(DIGEST_B)),
            ("signingInputSha256", json!(DIGEST_B)),
        ] {
            let mut receipt: Value = serde_json::from_slice(bytes).expect("receipt JSON parses");
            receipt[field] = value;
            let changed = canonicalize_json(&receipt).expect("changed receipt canonicalizes");
            assert_eq!(
                receipt_document_codes(revalidate_schema_test_receipt(&changed, candidate, suite)),
                [("config.unknown-key".to_owned(), format!("/{field}"))],
                "{field}"
            );
        }
    }

    fn receipt_document_codes(
        result: Result<SchemaTestReceipt, FixtureError>,
    ) -> Vec<(String, String)> {
        match result {
            Err(FixtureError::ReceiptDocument(report)) => report
                .diagnostics()
                .iter()
                .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
                .collect(),
            other => panic!("expected a receipt document refusal, got {other:?}"),
        }
    }

    #[test]
    fn the_registered_receipt_example_reads() {
        let example = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/examples/formats/schema-test-receipt.json");
        let bytes = std::fs::read(example).expect("the receipt example reads");
        let receipt =
            parse_canonical_schema_test_receipt(&bytes).expect("the receipt example is accepted");
        assert_eq!(receipt.canonical_bytes().expect("canonical"), bytes);
    }

    #[test]
    fn a_receipt_with_a_retired_header_names_the_command_that_rewrites_it() {
        let receipt = |api_version: &str, kind: &str| {
            canonicalize_json(&json!({
                "apiVersion": api_version,
                "kind": kind,
                "compilerSourceRevision": "compiler",
                "journeyFileSha256": DIGEST_A,
                "migrationPlanSha256": DIGEST_A,
                "postgresMajor": 17,
                "projectSourceRevision": "source",
                "registryRevision": DIGEST_A,
                "sourceClosureSha256": DIGEST_A,
                "successfulJourneyIds": ["journey"],
                "targetManagedSchemaFingerprint": DIGEST_A,
            }))
            .expect("receipt canonicalizes")
        };
        let retired = "registry.registrystack.org/breg-schema-test-receipt/v2";

        let Err(FixtureError::ReceiptDocument(report)) = read_schema_test_receipt(
            "build/schema-test-receipt.json",
            &receipt(retired, RECEIPT_KIND),
        ) else {
            panic!("a retired receipt header is refused");
        };
        let [diagnostic] = report.diagnostics() else {
            panic!("one diagnostic: {report:?}");
        };
        assert_eq!(diagnostic.code, "config.retired-api-version");
        assert_eq!(diagnostic.path, "/apiVersion");
        assert!(diagnostic.suggested_action.contains("bregctl test"));
        assert_eq!(
            diagnostic
                .source
                .as_ref()
                .map(|source| source.file.as_str()),
            Some("build/schema-test-receipt.json")
        );

        // The kind was renamed with the header, so an old receipt is refused
        // for its kind first; the message names the kind this reads.
        let Err(FixtureError::ReceiptDocument(report)) =
            read_schema_test_receipt(RECEIPT_FILE, &receipt(retired, "SchemaTestReceipt"))
        else {
            panic!("an old receipt is refused");
        };
        let codes: Vec<&str> = report
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.code.as_ref())
            .collect();
        assert_eq!(codes, ["config.retired-api-version", "config.wrong-kind"]);
        let wrong_kind = &report.diagnostics()[1];
        assert!(wrong_kind.message.contains(RECEIPT_KIND));

        let current =
            read_schema_test_receipt(RECEIPT_FILE, &receipt(RECEIPT_API_VERSION, RECEIPT_KIND))
                .expect("a current receipt reads");
        assert_eq!(current.postgres_major, 17);
        assert_eq!(
            current.canonical_bytes().expect("receipt canonicalizes"),
            receipt(RECEIPT_API_VERSION, RECEIPT_KIND)
        );
    }

    async fn assert_closed_response_negatives(
        suite: &ValidatedFixtureJourneys,
        candidate: &ValidatedSchemaTestCandidate,
    ) {
        let create = &suite.journeys[0].steps[0];
        let identifier = "123e4567-e89b-12d3-a456-426614174000";
        let unreadable = json!({
            "data": {
                "recordId": identifier,
                "revisionId": "1",
                "domainData": {
                    "jurisdiction": "zone-a", "label": "first", "note": "initial",
                    "quantity": 1, "record_id": "canary"
                }
            },
            "meta": {
                "registryId": "fixture-registry",
                "datasetId": "fixture-registry",
                "recordTypeId": "widget"
            },
        });
        assert_eq!(
            assert_response(create, StatusCode::CREATED, &unreadable),
            Err(FixtureError::ExpectationMismatch)
        );
        let mut bounded = unreadable.clone();
        bounded["data"]["domainData"]
            .as_object_mut()
            .unwrap()
            .remove("record_id");
        assert_response(create, StatusCode::CREATED, &bounded)
            .expect("current closed mutation envelope is admitted");
        bounded["data"]["snapshot"] = json!("breg1_00000000-0000-4000-8000-000000000001");
        assert_eq!(
            assert_response(create, StatusCode::CREATED, &bounded),
            Err(FixtureError::ResponseShapeRefused)
        );
        bounded["data"].as_object_mut().unwrap().remove("snapshot");
        assert_response(create, StatusCode::CREATED, &bounded)
            .expect("the exact three-member mutation record is admitted");

        let refusal = &suite.journeys[0].steps[5];
        let extra_refusal = json!({
            "type": "https://id.registrystack.org/problems/registry-breg/profile/not-authorized",
            "title": "Forbidden",
            "status": 403,
            "detail": "No access profile admits this caller for this request.",
            "code": "profile.not-authorized",
            "traceId": "11111111111111111111111111111111",
            "canaryDetail": "protected"
        });
        assert_eq!(
            assert_response(refusal, StatusCode::FORBIDDEN, &extra_refusal),
            Err(FixtureError::ResponseShapeRefused)
        );
        let changed_detail = json!({
            "type": "https://id.registrystack.org/problems/registry-breg/profile/not-authorized",
            "title": "Forbidden",
            "status": 403,
            "detail": "protected canary",
            "code": "profile.not-authorized",
            "traceId": "11111111111111111111111111111111"
        });
        assert_eq!(
            assert_response(refusal, StatusCode::FORBIDDEN, &changed_detail),
            Err(FixtureError::ExpectationMismatch)
        );
        let correlated_refusal = json!({
            "type": "https://id.registrystack.org/problems/registry-breg/profile/not-authorized",
            "title": "Forbidden",
            "status": 403,
            "detail": "No access profile admits this caller for this request.",
            "code": "profile.not-authorized",
            "traceId": "11111111111111111111111111111111"
        });
        let mismatched_trace = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(
                "traceparent",
                "00-22222222222222222222222222222222-3333333333333333-01",
            )
            .body(Body::from(
                serde_json::to_vec(&correlated_refusal).expect("problem response serializes"),
            ))
            .expect("problem response builds");
        let mut observations = BTreeMap::new();
        assert_eq!(
            accept_response(refusal, mismatched_trace, &mut observations, None, false).await,
            Err(FixtureError::ResponseShapeRefused),
            "the fixture executor refuses disagreement between body and header trace IDs"
        );
        let development_refusal = json!({
            "type": "https://id.registrystack.org/problems/registry-breg/profile/not-authorized",
            "title": "Forbidden",
            "status": 403,
            "detail": "No access profile admits this caller for this request.",
            "code": "profile.not-authorized",
            "traceId": "11111111111111111111111111111111",
            "failedCheck": "purpose"
        });
        assert_eq!(
            assert_response(refusal, StatusCode::FORBIDDEN, &development_refusal),
            Err(FixtureError::ResponseShapeRefused),
            "production refusal assertions reject development failedCheck"
        );
        assert_eq!(
            assert_response_with_observations_for_posture(
                refusal,
                StatusCode::FORBIDDEN,
                &development_refusal,
                &BTreeMap::new(),
                true,
            ),
            Ok(()),
            "development refusal assertions accept a closed FailedCheck label"
        );
        let invalid_failed_check = json!({
            "type": "https://id.registrystack.org/problems/registry-breg/profile/not-authorized",
            "title": "Forbidden",
            "status": 403,
            "detail": "No access profile admits this caller for this request.",
            "code": "profile.not-authorized",
            "traceId": "11111111111111111111111111111111",
            "failedCheck": "not-a-registered-check"
        });
        assert_eq!(
            assert_response_with_observations_for_posture(
                refusal,
                StatusCode::FORBIDDEN,
                &invalid_failed_check,
                &BTreeMap::new(),
                true,
            ),
            Err(FixtureError::ResponseShapeRefused),
            "development refusal assertions reject unknown failedCheck labels"
        );

        let malformed_list = json!({
            "items": [{
                "recordId": identifier,
                "revisionId": "1",
                "domainData": {"record_id": "canary"}
            }],
            "pageInfo": {"nextCursor": null},
            "meta": {
                "registryId": "fixture-registry",
                "datasetId": "fixture-registry",
                "recordTypeId": "widget"
            }
        });
        assert!(
            assert_response(&suite.journeys[0].steps[2], StatusCode::OK, &malformed_list,).is_err()
        );

        let list = &suite.journeys[0].steps[2];
        let observations = BTreeMap::from([(
            "first-widget".to_owned(),
            Observation {
                kind: ObservationKind::Record {
                    record_id: identifier.to_owned(),
                    etag: "\"breg-first\"".to_owned(),
                },
            },
        )]);
        let collection = |items: Vec<Value>| {
            json!({
                "items": items,
                "pageInfo": {"nextCursor": null},
                "meta": {
                    "registryId": "fixture-registry",
                    "datasetId": "fixture-registry",
                    "recordTypeId": "widget"
                }
            })
        };
        let member = |id: &str, label: &str| {
            json!({
                "recordId": id,
                "revisionId": "1",
                "domainData": {
                    "jurisdiction": "zone-a",
                    "label": label,
                    "note": "initial",
                    "quantity": 1
                }
            })
        };
        assert_response_with_observations(
            list,
            StatusCode::OK,
            &collection(vec![member(identifier, "first")]),
            &observations,
        )
        .expect("the exact captured member and declared values match");
        for changed in [
            collection(Vec::new()),
            collection(vec![
                member(identifier, "first"),
                member("123e4567-e89b-12d3-a456-426614174001", "extra"),
            ]),
            collection(vec![member(
                "123e4567-e89b-12d3-a456-426614174001",
                "first",
            )]),
            collection(vec![member(identifier, "wrong")]),
        ] {
            assert_eq!(
                assert_response_with_observations(list, StatusCode::OK, &changed, &observations,),
                Err(FixtureError::ExpectationMismatch),
                "missing, extra, wrong-identity, and wrong-value members are refused"
            );
        }

        let malformed_batch = json!({
            "results": [{"operation": "create"}, {"operation": "create"}],
            "snapshot": "breg1_00000000-0000-4000-8000-000000000001"
        });
        assert_eq!(
            assert_response(
                &suite.journeys[0].steps[4],
                StatusCode::OK,
                &malformed_batch,
            ),
            Err(FixtureError::ResponseShapeRefused)
        );

        assert_eq!(
            execute_scripted(suite, candidate, ScriptMode::Oversized)
                .await
                .unwrap_err(),
            FixtureError::ResponseTooLarge
        );
        assert_eq!(
            execute_scripted(suite, candidate, ScriptMode::PartialFailure)
                .await
                .unwrap_err(),
            FixtureError::ExpectationMismatch
        );
    }

    struct PackageFixture {
        prepared: PreparedPackage,
        package: VerifiedPackage,
        project: Vec<u8>,
        module: Vec<u8>,
        migration_plan: Vec<u8>,
    }

    fn validated_candidate(
        fixture: &PackageFixture,
        execution: &SchemaTestExecutionFacts,
        suite: &ValidatedFixtureJourneys,
    ) -> Result<ValidatedSchemaTestCandidate, FixtureError> {
        let modules = [FixtureModuleSource {
            id: "fixture-core",
            path: "sources/modules/fixture-core.yaml",
            bytes: &fixture.module,
            assets: &[],
        }];
        validate_schema_test_candidate(
            &fixture.package,
            &SchemaTestSources {
                project: FixtureSourceFile {
                    path: "sources/project.yaml",
                    bytes: &fixture.project,
                },
                project_assets: &[],
                modules: &modules,
                migration_plan: FixtureSourceFile {
                    path: "database/migration-plan.json",
                    bytes: &fixture.migration_plan,
                },
            },
            execution,
            suite,
        )
    }

    fn package_fixture(schema_fingerprint: &str) -> PackageFixture {
        package_fixture_with_journeys(schema_fingerprint, JOURNEY_SOURCE)
    }

    fn package_fixture_with_journeys(
        schema_fingerprint: &str,
        journey_source: &[u8],
    ) -> PackageFixture {
        let module = parse_module_yaml(MODULE_SOURCE).expect("module fixture parses");
        let digest = module_digest(&module);
        let project = production_project_source(&digest, COMPILER_SOURCE_REVISION);
        let prepared = prepare_package(PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: COMPILER_SOURCE_REVISION.to_owned(),
            schema_fingerprint: schema_fingerprint.to_owned(),
            project: PackageSourceFile {
                path: "sources/project.yaml".to_owned(),
                bytes: project.clone(),
            },
            modules: vec![PackageModuleSource {
                id: "fixture-core".to_owned(),
                path: "sources/modules/fixture-core.yaml".to_owned(),
                bytes: MODULE_SOURCE.to_vec(),
                assets: Vec::new(),
            }],
            fixture_journeys: PackageSourceFile {
                path: FIXTURE_JOURNEYS_PATH.to_owned(),
                bytes: journey_source.to_vec(),
            },
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        })
        .expect("fixture package prepares");
        let migration_plan = prepared
            .file_bytes()
            .get("database/migration-plan.json")
            .expect("prepared package contains migration plan")
            .clone();
        let temporary = tempfile::tempdir().expect("temporary root creates");
        let package_root = temporary
            .path()
            .canonicalize()
            .expect("temporary root canonicalizes")
            .join("package");
        prepared
            .publish_to_directory(&package_root)
            .expect("local package publishes");
        let package = load_package(
            &package_root,
            &PackageLoadContext {
                posture: registry_platform_config::Posture::Development,
            },
        )
        .expect("fixture package rederives and verifies");
        PackageFixture {
            prepared,
            package,
            project,
            module: MODULE_SOURCE.to_vec(),
            migration_plan,
        }
    }

    fn production_prepared_package(source_revision: &str) -> PreparedPackage {
        let module = parse_module_yaml(MODULE_SOURCE).expect("module fixture parses");
        let digest = module_digest(&module);
        let project = production_project_source(&digest, source_revision);
        prepare_package(PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: source_revision.to_owned(),
            schema_fingerprint: DIGEST_A.to_owned(),
            project: PackageSourceFile {
                path: "sources/project.yaml".to_owned(),
                bytes: project,
            },
            modules: vec![PackageModuleSource {
                id: "fixture-core".to_owned(),
                path: "sources/modules/fixture-core.yaml".to_owned(),
                bytes: MODULE_SOURCE.to_vec(),
                assets: Vec::new(),
            }],
            fixture_journeys: PackageSourceFile {
                path: FIXTURE_JOURNEYS_PATH.to_owned(),
                bytes: JOURNEY_SOURCE.to_vec(),
            },
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        })
        .expect("Production candidate package prepares")
    }

    fn production_project_source(module_digest: &str, source_revision: &str) -> Vec<u8> {
        String::from_utf8(PROJECT_TEMPLATE.to_vec())
            .expect("project fixture is UTF-8")
            .replace("MODULE_DIGEST", module_digest)
            .replace(
                "canonicalBaseIri: https://fixture.invalid",
                "canonicalBaseIri: https://fixture.example.test",
            )
            .replace(
                "sourceRevision: fixture-project-source",
                &format!("sourceRevision: {source_revision}"),
            )
            .into_bytes()
    }

    fn execution_facts(
        package: &VerifiedPackage,
        schema_fingerprint: &str,
        postgres_major: u16,
    ) -> SchemaTestExecutionFacts {
        SchemaTestExecutionFacts::from_database_snapshot(DatabaseExecutionSnapshot {
            current_database: "fixture_test_database".to_owned(),
            package_id: package.manifest().package_id.clone(),
            package_digest: package.package_digest().to_owned(),
            schema_fingerprint: schema_fingerprint.to_owned(),
            postgres_major,
            maintenance_status: "ready".to_owned(),
        })
    }

    #[derive(Clone, Copy)]
    enum ScriptMode {
        Success,
        Oversized,
        PartialFailure,
    }

    async fn execute_scripted(
        suite: &ValidatedFixtureJourneys,
        candidate: &ValidatedSchemaTestCandidate,
        mode: ScriptMode,
    ) -> Result<SuccessfulFixtureJourneys, FixtureError> {
        for journey in &suite.journeys {
            let mut observations = BTreeMap::<String, Observation>::new();
            for (index, step) in journey.steps.iter().enumerate() {
                let _request = fixture_request("test-journey", step, &observations, "a.b.c")?;
                let response = scripted_response(index, mode)?;
                let status = response.status();
                let headers = response.headers().clone();
                let bytes = to_bytes(response.into_body(), MAX_RESPONSE_BYTES)
                    .await
                    .map_err(|_| FixtureError::ResponseTooLarge)?;
                let document =
                    parse_json_strict(&bytes).map_err(|_| FixtureError::ResponseShapeRefused)?;
                assert_response_with_observations(step, status, &document, &observations)?;
                if !step.capture_results.is_empty() {
                    capture_immediate_action_results(step, &document, &mut observations)?;
                }
                if let Some(capture) = step.capture.as_ref() {
                    let kind = capture_observation_kind(step, &headers, &document)?;
                    observations.insert(capture.clone(), Observation { kind });
                }
            }
        }
        Ok(SuccessfulFixtureJourneys {
            registry_revision: suite.registry_revision.clone(),
            file_sha256: suite.file_sha256.clone(),
            journey_ids: sorted_journey_ids(suite),
            candidate_binding_sha256: candidate_binding_sha256(candidate),
        })
    }

    #[test]
    fn journey_action_result_captures_are_unique_within_the_map_and_across_the_journey() {
        let fixture = package_fixture(DIGEST_A);
        let source = String::from_utf8(JOURNEY_SOURCE.to_vec())
            .unwrap()
            .replacen(
                "      - id: list-widgets\n        recordType: widget",
                "      - id: invoke-widget-action\n        action: register-widgets",
                1,
            );
        for capture_results in [
            "captureResults: {first: repeated, second: repeated}",
            "captureResults: {first: first-widget}",
        ] {
            let changed = source.replacen(
                "        request: {type: list}",
                &format!("        request: {{type: invoke}}\n        {capture_results}"),
                1,
            );
            assert_eq!(
                refusal(validate_fixture_journeys(
                    changed.as_bytes(),
                    fixture.package.registry()
                ))
                .0,
                "breg.journeys.capture-duplicate"
            );
        }
    }

    #[test]
    fn fixed_problem_details_are_closed_and_retired_plan_refusals_are_unrecognized() {
        for (status, code) in [
            (400, "query.invalid"),
            (400, "request.invalid"),
            (400, "access-profile.ambiguous"),
            (403, "profile.not-authorized"),
            (404, "resource.not-found"),
            (404, "lookup.unresolved"),
            (409, "mutation.conflict"),
            (409, "mutation.proposal-required"),
            (409, "idempotency.key-reused"),
            (412, "action.guard-failed"),
            (412, "precondition.failed"),
            (415, "unsupported.media-type"),
            (422, "field.rule-failed"),
            (428, "precondition.required"),
            (500, "action.handler-failed"),
            (503, "source.unavailable"),
            (503, "service.unavailable"),
        ] {
            let (_, details) = problem_contract(status, Some(code)).expect("registered problem");
            assert_eq!(details.len(), 1, "{code} carries exactly one detail");
        }
        assert_eq!(
            problem_contract(403, Some("write.outside-boundary")),
            Some((
                "Forbidden",
                &["The write falls outside what the selected access profile may write: its row boundary or a disclosure condition."][..],
            )),
        );
        assert!(problem_contract(412, Some("write.outside-boundary")).is_none());
        assert!(problem_contract(400, Some("request.plan_refused")).is_none());
        assert!(problem_contract(503, Some("request.plan_refused")).is_none());
    }

    #[test]
    fn evidence_golden_journey_accepts_only_the_exact_unresolved_lookup_problem() {
        let project = parse_project_yaml(include_bytes!(
            "../../../products/breg/evidence/registry/registry.yaml"
        ))
        .expect("maintained Evidence registry parses");
        let registry = compile_project_with_assets(&project, &[], &[], CompileProfile::Authoring)
            .expect("maintained Evidence registry compiles");
        let suite = validate_fixture_journeys(
            include_bytes!("../../../products/breg/evidence/registry/tests/journeys.yaml"),
            &registry,
        )
        .expect("the complete native composition journey validates");
        let step = &suite.journeys[0].steps[3];
        assert_eq!(step.id, "source-unresolved-is-not-a-negative-status");
        let problem = json!({
            "type":"https://id.registrystack.org/problems/registry-breg/lookup/unresolved",
            "title":"Not Found", "status":404,
            "detail":"The lookup did not resolve exactly one record.",
            "code":"lookup.unresolved", "traceId":"11111111111111111111111111111111"
        });
        assert_response(step, StatusCode::NOT_FOUND, &problem)
            .expect("the exact runtime response satisfies the declared refusal");
        let mut incorrect = problem.clone();
        incorrect["detail"] = json!("The requested resource was not found.");
        assert_eq!(
            assert_response(step, StatusCode::NOT_FOUND, &incorrect),
            Err(FixtureError::ExpectationMismatch)
        );
        assert_eq!(
            assert_response(step, StatusCode::BAD_REQUEST, &problem),
            Err(FixtureError::ExpectationMismatch)
        );
    }

    #[test]
    fn handler_and_pattern_problem_responses_are_closed_against_compiled_bindings() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/acceptance/person-registration-rhai");
        let mut project =
            parse_project_yaml(&std::fs::read(root.join("registry.yaml")).unwrap()).unwrap();
        project
            .entities
            .iter_mut()
            .find(|entity| entity.id == "person")
            .unwrap()
            .fields
            .iter_mut()
            .find(|field| field.id == "display-name")
            .unwrap()
            .pattern = Some(".*".to_owned());
        let assets = project
            .functions
            .iter()
            .map(|function| function.source.clone())
            .map(|script| ModuleAssetSource {
                module: None,
                bytes: std::fs::read(root.join(&script)).unwrap(),
                path: script,
            })
            .collect::<Vec<_>>();
        let registry =
            compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring).unwrap();
        let suite = validate_fixture_journeys(
            &std::fs::read(root.join("tests/journeys.yaml")).unwrap(),
            &registry,
        )
        .unwrap();
        let refusal = suite
            .journeys
            .iter()
            .flat_map(|journey| &journey.steps)
            .find(|step| step.expect.problem_code.as_deref() == Some("action.refused"))
            .unwrap();
        let document = json!({"type":crate::problem::ProblemCode::ActionRefused.type_uri(),"title":"Unprocessable Entity","status":422,"detail":refusal.problem_bindings.refusal_label,"code":"action.refused","traceId":"11111111111111111111111111111111","refusalCode":"blank-name","fieldPath":"/input/givenName"});
        assert_response(refusal, StatusCode::UNPROCESSABLE_ENTITY, &document).unwrap();
        let mut no_field = document.clone();
        no_field.as_object_mut().unwrap().remove("fieldPath");
        assert_response(refusal, StatusCode::UNPROCESSABLE_ENTITY, &no_field).unwrap();
        for (field, value) in [
            ("detail", json!("private-canary")),
            ("refusalCode", json!("unknown")),
            ("fieldPath", json!("/input/given-name")),
            ("fieldPath", json!("/input/unknown")),
            ("data", json!("private-canary")),
        ] {
            let mut changed = document.clone();
            changed[field] = value;
            assert!(assert_response(refusal, StatusCode::UNPROCESSABLE_ENTITY, &changed).is_err());
        }
        let pattern = suite
            .journeys
            .iter()
            .flat_map(|journey| &journey.steps)
            .find(|step| step.id == "ordinary-create-enforces-identifier-pattern")
            .unwrap();
        let document = json!({"type":crate::problem::ProblemCode::FieldRuleFailed.type_uri(),"title":"Unprocessable Entity","status":422,"detail":"A field rule was not satisfied.","code":"field.rule-failed","traceId":"11111111111111111111111111111111","fieldPath":"/identifier","rule":"pattern","constraint":{"recordType":"person","constraintId":"identifier.pattern","field":"identifier"}});
        assert_response(pattern, StatusCode::UNPROCESSABLE_ENTITY, &document).unwrap();
        for (field, value) in [
            ("detail", json!("private-canary")),
            ("fieldPath", json!("/data/identifier")),
            ("rule", json!("vocabulary")),
            (
                "constraint",
                json!({"recordType":"unrelated","constraintId":"identifier.pattern","field":"identifier"}),
            ),
            (
                "constraint",
                json!({"recordType":"person","constraintId":"other.pattern","field":"identifier"}),
            ),
            (
                "constraint",
                json!({"recordType":"person","constraintId":"identifier.pattern","field":"display-name"}),
            ),
            ("value", json!("private-canary")),
        ] {
            let mut changed = document.clone();
            changed[field] = value;
            assert!(assert_response(pattern, StatusCode::UNPROCESSABLE_ENTITY, &changed).is_err());
        }
        for missing_keys in [
            vec!["fieldPath"],
            vec!["rule"],
            vec!["constraint"],
            vec!["fieldPath", "rule", "constraint"],
        ] {
            let mut missing = document.clone();
            for key in missing_keys {
                missing.as_object_mut().unwrap().remove(key);
            }
            assert!(assert_response(pattern, StatusCode::UNPROCESSABLE_ENTITY, &missing).is_err());
        }
        let generic = suite
            .journeys
            .iter()
            .flat_map(|journey| &journey.steps)
            .find(|step| step.id == "duplicate-identifier")
            .unwrap();
        let generic_document = json!({"type":crate::problem::ProblemCode::MutationConflict.type_uri(),"title":"Conflict","status":409,"detail":"The mutation conflicts with current state.","code":"mutation.conflict","traceId":"11111111111111111111111111111111"});
        assert_response(generic, StatusCode::CONFLICT, &generic_document).unwrap();
        assert!(assert_response(generic, StatusCode::UNPROCESSABLE_ENTITY, &document).is_err());
        assert!(assert_response(pattern, StatusCode::CONFLICT, &generic_document).is_err());

        let mut concealed = (*generic).clone();
        concealed.problem_bindings = FixtureProblemBindings::default();
        concealed.expect.status = 409;
        concealed.expect.problem_code = Some("mutation.conflict".to_owned());
        assert_response(&concealed, StatusCode::CONFLICT, &generic_document).unwrap();
        assert!(assert_response(&concealed, StatusCode::CONFLICT, &document).is_err());
        let invalid = suite
            .journeys
            .iter()
            .flat_map(|journey| &journey.steps)
            .find(|step| step.id == "omitted-patch-missing-condition")
            .unwrap();
        let document = json!({"type":crate::problem::ProblemCode::RequestInvalid.type_uri(),"title":"Bad Request","status":400,"detail":"The request is invalid.","code":"request.invalid","traceId":"11111111111111111111111111111111","fieldPath":"/preconditions/registerId"});
        assert_response(invalid, StatusCode::BAD_REQUEST, &document).unwrap();
        for path in ["/preconditions/unknown", "/private/path", "/input/register"] {
            let mut changed = document.clone();
            changed["fieldPath"] = json!(path);
            assert!(assert_response(invalid, StatusCode::BAD_REQUEST, &changed).is_err());
        }
    }

    fn row_local_constraint_suite(fields: &str, data: &str) -> ValidatedFixtureJourneys {
        let module = parse_module_yaml(MODULE_SOURCE).expect("module fixture parses");
        let source = String::from_utf8(production_project_source(
            &module_digest(&module),
            COMPILER_SOURCE_REVISION,
        ))
        .unwrap()
        .replacen(
            "      - {id: quantity, type: int64, required: true, classification: public}\n",
            "      - {id: quantity, type: int64, required: true, classification: public}\n      - {id: valid-from, type: int64, classification: public}\n      - {id: valid-to, type: int64, classification: public}\n",
            1,
        )
        .replacen(
            "      - {type: unique, fields: [label]}\n",
            "      - {type: unique, fields: [label]}\n      - {id: chronological, type: compare, left: valid-from, operator: less-than-or-equal, right: valid-to}\n      - {id: bounded-quantity, type: int-range, field: quantity, minimum: 0, maximum: 10}\n",
            1,
        )
        .replacen(
            "          readableFields: [jurisdiction, label, note, quantity]\n          writableFields: [jurisdiction, label, note, quantity]\n",
            &format!("          readableFields: [{fields}]\n          writableFields: [{fields}]\n"),
            1,
        );
        let project = parse_project_yaml(source.as_bytes()).expect("constraint project parses");
        let registry =
            compile_project_with_assets(&project, &[module], &[], CompileProfile::Authoring)
                .expect("constraint project compiles");
        let step = |id: &str, request: &str| {
            format!(
                "      - id: {id}\n        recordType: widget\n        accessProfile: operator\n        claims:\n          principal: fixture-operator\n          scopes: [fixture:write]\n          purpose: case-management\n          directClaims: {{jurisdiction: zone-a}}\n        request: {request}\n        expect: {{outcome: refusal, status: 422, problemCode: field.rule-failed}}\n"
            )
        };
        let journeys = format!(
            "apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys\njourneys:\n  - id: widget-constraints\n    steps:\n{}{}",
            step(
                "create-out-of-order",
                &format!("{{type: create, data: {{jurisdiction: zone-a, label: first, quantity: 1, {data}}}}}"),
            ),
            step(
                "batch-out-of-order",
                &format!("{{type: batch, items: [{{type: create, data: {{jurisdiction: zone-a, label: second, quantity: 1, {data}}}}}]}}"),
            ),
        );
        validate_fixture_journeys(journeys.as_bytes(), &registry)
            .expect("constraint journeys validate")
    }

    #[test]
    fn guard_failed_problem_accepts_a_bound_guard_label_as_its_detail() {
        let suite = row_local_constraint_suite(
            "jurisdiction, label, note, quantity, valid-from, valid-to",
            "validFrom: 2, validTo: 1",
        );
        let label = "Only an active parent takes a child.";
        let mut guard_step = suite.journeys[0].steps[0].clone();
        guard_step.expect.status = 412;
        guard_step.expect.problem_code = Some("action.guard-failed".to_owned());
        guard_step
            .problem_bindings
            .guard_labels
            .insert(("parent-inactive".to_owned(), label.to_owned()));
        let problem = |reason: &str, detail: &str| {
            json!({
                "type": crate::problem::type_uri("action.guard-failed"),
                "title": "Precondition Failed",
                "status": 412,
                "detail": detail,
                "code": "action.guard-failed",
                "traceId": "11111111111111111111111111111111",
                "guardReason": reason
            })
        };
        assert_response(
            &guard_step,
            StatusCode::PRECONDITION_FAILED,
            &problem("parent-inactive", label),
        )
        .expect("a bound label is the detail of the refusal that names its reason");
        assert_response(
            &guard_step,
            StatusCode::PRECONDITION_FAILED,
            &problem("parent-inactive", "The action guard was not satisfied."),
        )
        .expect("the generic detail stays admitted");
        for (reason, detail) in [
            ("other-reason", label),
            ("parent-inactive", "Some other text."),
        ] {
            assert!(
                assert_response(
                    &guard_step,
                    StatusCode::PRECONDITION_FAILED,
                    &problem(reason, detail),
                )
                .is_err(),
                "a detail that is no bound label for its reason is refused"
            );
        }
    }

    #[test]
    fn proposal_required_problem_must_list_action_ids() {
        let suite = row_local_constraint_suite(
            "jurisdiction, label, note, quantity, valid-from, valid-to",
            "validFrom: 2, validTo: 1",
        );
        let mut step = suite.journeys[0].steps[0].clone();
        step.expect.status = 409;
        step.expect.problem_code = Some("mutation.proposal-required".to_owned());
        let code = crate::problem::ProblemCode::MutationProposalRequired;
        let problem = json!({
            "type": code.type_uri(),
            "title": "Conflict",
            "status": 409,
            "detail": code.description(),
            "code": "mutation.proposal-required",
            "traceId": "11111111111111111111111111111111",
            "actions": ["correct-label"]
        });
        assert_response(&step, StatusCode::CONFLICT, &problem).unwrap();
        let mut none_startable = problem.clone();
        none_startable["actions"] = json!([]);
        assert_response(&step, StatusCode::CONFLICT, &none_startable).unwrap();
        let mut absent = problem.clone();
        absent.as_object_mut().unwrap().remove("actions");
        assert!(assert_response(&step, StatusCode::CONFLICT, &absent).is_err());
        for actions in [json!("correct-label"), json!([1]), json!(["Not An Action"])] {
            let mut changed = problem.clone();
            changed["actions"] = actions;
            assert!(assert_response(&step, StatusCode::CONFLICT, &changed).is_err());
        }
        // The reviewed conflict carries no Action list.
        let mut conflict = suite.journeys[0].steps[0].clone();
        conflict.expect.status = 409;
        conflict.expect.problem_code = Some("mutation.conflict".to_owned());
        conflict.problem_bindings = FixtureProblemBindings::default();
        let generic = json!({
            "type": crate::problem::type_uri("mutation.conflict"),
            "title": "Conflict",
            "status": 409,
            "detail": "The mutation conflicts with current state.",
            "code": "mutation.conflict",
            "traceId": "11111111111111111111111111111111"
        });
        assert_response(&conflict, StatusCode::CONFLICT, &generic).unwrap();
        let mut listed = generic;
        listed["actions"] = json!(["correct-label"]);
        assert!(assert_response(&conflict, StatusCode::CONFLICT, &listed).is_err());
    }

    #[test]
    fn guard_failed_problem_accepts_only_a_local_id_guard_reason() {
        let suite = row_local_constraint_suite(
            "jurisdiction, label, note, quantity, valid-from, valid-to",
            "validFrom: 2, validTo: 1",
        );
        let mut guard_step = suite.journeys[0].steps[0].clone();
        guard_step.expect.status = 412;
        guard_step.expect.problem_code = Some("action.guard-failed".to_owned());
        let guard_problem = json!({
            "type": crate::problem::type_uri("action.guard-failed"),
            "title": "Precondition Failed",
            "status": 412,
            "detail": "The action guard was not satisfied.",
            "code": "action.guard-failed",
            "traceId": "11111111111111111111111111111111",
            "guardReason": "parent-inactive"
        });

        for reason in [
            "a",
            "parent-inactive",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            let mut changed = guard_problem.clone();
            changed["guardReason"] = json!(reason);
            assert_response(&guard_step, StatusCode::PRECONDITION_FAILED, &changed)
                .expect("a declared LocalId guard reason is an admitted guard-failure extension");
        }

        for malformed in [
            "",
            "123",
            "Parent-inactive",
            "parent inactive",
            "parent-inactive-reason-that-exceeds-the-sixty-four-byte-local-id-boundary-1",
        ] {
            let mut changed = guard_problem.clone();
            changed["guardReason"] = json!(malformed);
            assert!(
                assert_response(&guard_step, StatusCode::PRECONDITION_FAILED, &changed).is_err(),
                "a malformed guard reason is refused"
            );
        }
        let mut numeric = guard_problem.clone();
        numeric["guardReason"] = json!(123);
        assert!(
            assert_response(&guard_step, StatusCode::PRECONDITION_FAILED, &numeric).is_err(),
            "a non-string guard reason is refused"
        );

        let mut precondition_step = guard_step.clone();
        precondition_step.expect.problem_code = Some("precondition.failed".to_owned());
        let mut misplaced = guard_problem;
        misplaced["type"] = json!(crate::problem::type_uri("precondition.failed"));
        misplaced["detail"] = json!("The mutation precondition failed.");
        misplaced["code"] = json!("precondition.failed");
        assert!(
            assert_response(
                &precondition_step,
                StatusCode::PRECONDITION_FAILED,
                &misplaced,
            )
            .is_err(),
            "guardReason is refused on another 412 Problem"
        );
    }

    #[test]
    fn row_local_constraint_problem_members_are_closed_against_declared_constraints() {
        let suite = row_local_constraint_suite(
            "jurisdiction, label, note, quantity, valid-from, valid-to",
            "validFrom: 2, validTo: 1",
        );
        let generic = json!({"type":crate::problem::ProblemCode::FieldRuleFailed.type_uri(),"title":"Unprocessable Entity","status":422,"detail":"A field rule was not satisfied.","code":"field.rule-failed","traceId":"11111111111111111111111111111111"});
        let mut compare = generic.clone();
        compare["fieldPath"] = json!("/validFrom");
        compare["rule"] = json!("compare");
        compare["constraint"] = json!({
            "recordType": "widget",
            "constraintId": "chronological",
            "left": "valid-from",
            "right": "valid-to",
        });
        let mut range = generic.clone();
        range["fieldPath"] = json!("/quantity");
        range["rule"] = json!("int-range");
        range["constraint"] = json!({
            "recordType": "widget",
            "constraintId": "bounded-quantity",
            "field": "quantity",
        });
        for step in &suite.journeys[0].steps {
            assert_response(step, StatusCode::UNPROCESSABLE_ENTITY, &generic).unwrap();
            assert_response(step, StatusCode::UNPROCESSABLE_ENTITY, &compare).unwrap();
            assert_response(step, StatusCode::UNPROCESSABLE_ENTITY, &range).unwrap();
            for (document, field, value) in [
                (&compare, "fieldPath", json!("/valid-from")),
                (&compare, "rule", json!("int-range")),
                (
                    &compare,
                    "constraint",
                    json!({"recordType":"unrelated","constraintId":"chronological","left":"valid-from","right":"valid-to"}),
                ),
                (
                    &compare,
                    "constraint",
                    json!({"recordType":"widget","constraintId":"undeclared","left":"valid-from","right":"valid-to"}),
                ),
                (
                    &compare,
                    "constraint",
                    json!({"recordType":"widget","constraintId":"chronological","left":"validFrom","right":"valid-to"}),
                ),
                (
                    &compare,
                    "constraint",
                    json!({"recordType":"widget","constraintId":"chronological","left":"valid-to","right":"valid-to"}),
                ),
                (
                    &compare,
                    "constraint",
                    json!({"recordType":"widget","constraintId":"chronological","left":"valid-from","right":"label"}),
                ),
                (&range, "rule", json!("vocabulary")),
                (
                    &range,
                    "constraint",
                    json!({"recordType":"widget","constraintId":"bounded-quantity","field":"label"}),
                ),
                (
                    &range,
                    "constraint",
                    json!({"recordType":"widget","constraintId":"chronological","field":"quantity"}),
                ),
                (&compare, "detail", json!("private-canary")),
            ] {
                let mut changed = document.clone();
                changed[field] = value;
                assert_eq!(
                    assert_response(step, StatusCode::UNPROCESSABLE_ENTITY, &changed),
                    Err(FixtureError::ExpectationMismatch),
                    "{field}"
                );
            }
            for (document, field, value) in [
                (&compare, "value", json!("private-canary")),
                (&generic, "rule", json!("compare")),
                (&generic, "fieldPath", json!("/validFrom")),
            ] {
                let mut changed = document.clone();
                changed[field] = value;
                assert_eq!(
                    assert_response(step, StatusCode::UNPROCESSABLE_ENTITY, &changed),
                    Err(FixtureError::ResponseShapeRefused),
                    "{field}"
                );
            }
            for missing_keys in [
                vec!["recordType"],
                vec!["left"],
                vec!["left", "right"],
                vec!["recordType", "left", "right"],
            ] {
                let mut missing = compare.clone();
                for key in missing_keys {
                    missing["constraint"].as_object_mut().unwrap().remove(key);
                }
                assert!(assert_response(step, StatusCode::UNPROCESSABLE_ENTITY, &missing).is_err());
            }
            let mut without_id = compare.clone();
            without_id["constraint"]
                .as_object_mut()
                .unwrap()
                .remove("constraintId");
            assert_eq!(
                assert_response(step, StatusCode::UNPROCESSABLE_ENTITY, &without_id),
                Err(FixtureError::ResponseShapeRefused)
            );
            let mut other_code = (*step).clone();
            other_code.expect.status = 409;
            other_code.expect.problem_code = Some("idempotency.key-reused".to_owned());
            let mut idempotency = compare.clone();
            idempotency["type"] =
                json!(crate::problem::ProblemCode::IdempotencyConflict.type_uri());
            idempotency["title"] = json!("Conflict");
            idempotency["status"] = json!(409);
            idempotency["code"] = json!("idempotency.key-reused");
            idempotency["detail"] = json!(
                problem_contract(409, Some("idempotency.key-reused"))
                    .unwrap()
                    .1[0]
            );
            assert_eq!(
                assert_response(&other_code, StatusCode::CONFLICT, &idempotency),
                Err(FixtureError::ResponseShapeRefused)
            );
        }
    }

    #[test]
    fn row_local_constraint_problem_members_require_every_referenced_field_readable() {
        let suite = row_local_constraint_suite(
            "jurisdiction, label, note, quantity, valid-from",
            "validFrom: 2",
        );
        let compare = json!({
            "type": crate::problem::ProblemCode::FieldRuleFailed.type_uri(),
            "title": "Unprocessable Entity",
            "status": 422,
            "detail": "A field rule was not satisfied.",
            "code": "field.rule-failed",
            "traceId": "11111111111111111111111111111111",
            "fieldPath": "/validFrom",
            "rule": "compare",
            "constraint": {
                "recordType": "widget",
                "constraintId": "chronological",
                "left": "valid-from",
                "right": "valid-to",
            },
        });
        for step in &suite.journeys[0].steps {
            assert_eq!(
                assert_response(step, StatusCode::UNPROCESSABLE_ENTITY, &compare),
                Err(FixtureError::ExpectationMismatch)
            );
        }
    }

    fn field_rule_suite() -> ValidatedFixtureJourneys {
        let project = parse_project_yaml(include_bytes!(
            "../tests/fixtures/field-rule-journeys/project.yaml"
        ))
        .expect("field rule project parses");
        let registry = compile_project_with_assets(&project, &[], &[], CompileProfile::Authoring)
            .expect("field rule project compiles");
        validate_fixture_journeys(
            include_bytes!("../tests/fixtures/field-rule-journeys/journeys.yaml"),
            &registry,
        )
        .expect("field rule journeys validate")
    }

    fn suite_step<'a>(suite: &'a ValidatedFixtureJourneys, id: &str) -> &'a ValidatedStep {
        suite
            .journeys
            .iter()
            .flat_map(|journey| &journey.steps)
            .find(|step| step.id == id)
            .unwrap_or_else(|| panic!("step `{id}` is declared"))
    }

    /// A `field.rule-failed` Problem with `members` beside the fixed ones.
    fn field_rule_problem(members: Value) -> Value {
        let code = ProblemCode::FieldRuleFailed;
        let mut problem = json!({
            "type": code.type_uri(),
            "title": code.title(),
            "status": code.status(),
            "detail": code.description(),
            "code": code.code(),
            "traceId": "11111111111111111111111111111111",
        });
        problem
            .as_object_mut()
            .unwrap()
            .extend(members.as_object().unwrap().clone());
        problem
    }

    #[test]
    fn a_stored_pattern_problem_matches_every_write_and_no_submit() {
        let suite = field_rule_suite();
        let named = |field: &str| {
            field_rule_problem(json!({
                "fieldPath": "/shelfMark",
                "rule": "pattern",
                "constraint": {
                    "recordType": "note",
                    "constraintId": format!("{field}.pattern"),
                    "field": field,
                },
            }))
        };
        let answer = |step: &str, document: &Value| {
            assert_response(
                suite_step(&suite, step),
                StatusCode::UNPROCESSABLE_ENTITY,
                document,
            )
        };
        for step in ["create-bad-mark", "invoke-bad-mark", "apply-bad-mark"] {
            assert_eq!(answer(step, &named("shelf-mark")), Ok(()), "{step}");
            assert_eq!(
                answer(step, &named("kind")),
                Err(FixtureError::ExpectationMismatch),
                "{step}"
            );
        }
        assert_eq!(
            answer("submit-unneeded-reason", &named("shelf-mark")),
            Err(FixtureError::ExpectationMismatch)
        );
    }

    #[test]
    fn conditional_rule_problems_on_a_record_write_match_only_declared_rules() {
        let suite = field_rule_suite();
        let step = suite_step(&suite, "create-without-reason");
        let named = |rule: &str, constraint_id: &str| {
            field_rule_problem(json!({
                "fieldPath": "/lateReason",
                "rule": rule,
                "constraint": {
                    "recordType": "note",
                    "constraintId": constraint_id,
                    "field": "late-reason",
                },
            }))
        };
        let answer = |step: &ValidatedStep, document: &Value| {
            assert_response(step, StatusCode::UNPROCESSABLE_ENTITY, document)
        };
        for rule in ["required-when", "allowed-when"] {
            let problem = named(rule, &format!("late-reason.{rule}"));
            assert_eq!(answer(step, &problem), Ok(()), "{rule}");
        }
        for problem in [
            named("allowed-when", "late-reason.required-when"),
            named("required-when", "kind.required-when"),
        ] {
            assert_eq!(
                answer(step, &problem),
                Err(FixtureError::ExpectationMismatch)
            );
        }
        // Only an Action answers a rule without its constraint.
        assert_eq!(
            answer(
                step,
                &field_rule_problem(json!({"fieldPath": "/lateReason", "rule": "required-when"})),
            ),
            Err(FixtureError::ResponseShapeRefused)
        );
    }

    #[test]
    fn conditional_rule_problems_on_an_action_match_only_declared_input_rules() {
        let suite = field_rule_suite();
        let clerk = suite_step(&suite, "invoke-without-approver");
        let intake = suite_step(&suite, "intake-without-reason");
        for (step, members) in [
            // A stored constraint failure answers no field detail.
            (clerk, json!({})),
            (intake, json!({})),
            (
                clerk,
                json!({"fieldPath": "/approverName", "rule": "required-when"}),
            ),
            (
                intake,
                json!({"fieldPath": "/approverName", "rule": "required-when"}),
            ),
            (
                clerk,
                json!({"fieldPath": "/givenReason", "rule": "required-when"}),
            ),
            (
                clerk,
                json!({"fieldPath": "/givenReason", "rule": "allowed-when"}),
            ),
            // The rule comes from a Record field that `intake` cannot read.
            (intake, json!({"fieldPath": "/givenReason"})),
        ] {
            assert_eq!(
                assert_response(
                    step,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &field_rule_problem(members.clone()),
                ),
                Ok(()),
                "{} {members}",
                step.id
            );
        }
        for (step, members, error) in [
            (
                clerk,
                json!({"fieldPath": "/approverName", "rule": "allowed-when"}),
                FixtureError::ExpectationMismatch,
            ),
            (
                clerk,
                json!({"fieldPath": "/kind", "rule": "required-when"}),
                FixtureError::ExpectationMismatch,
            ),
            (
                clerk,
                json!({"fieldPath": "/input/givenReason", "rule": "required-when"}),
                FixtureError::ExpectationMismatch,
            ),
            (
                clerk,
                json!({"fieldPath": "/givenReason", "rule": 1}),
                FixtureError::ExpectationMismatch,
            ),
            (
                clerk,
                json!({"fieldPath": "/givenReason"}),
                FixtureError::ExpectationMismatch,
            ),
            (
                intake,
                json!({"fieldPath": "/givenReason", "rule": "required-when"}),
                FixtureError::ExpectationMismatch,
            ),
            (
                clerk,
                json!({
                    "fieldPath": "/givenReason",
                    "rule": "required-when",
                    "constraint": {
                        "recordType": "note",
                        "constraintId": "late-reason.required-when",
                        "field": "late-reason",
                    },
                }),
                FixtureError::ExpectationMismatch,
            ),
            (
                clerk,
                json!({"rule": "required-when"}),
                FixtureError::ResponseShapeRefused,
            ),
        ] {
            assert_eq!(
                assert_response(
                    step,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &field_rule_problem(members.clone()),
                ),
                Err(error),
                "{} {members}",
                step.id
            );
        }
    }

    #[test]
    fn candidate_rule_problems_on_proposal_submit_match_only_the_disclosed_form() {
        let suite = field_rule_suite();
        let clerk = suite_step(&suite, "submit-unneeded-reason");
        let intake = suite_step(&suite, "intake-submit-unneeded-reason");
        let named = |record_type: &str, constraint_id: &str| {
            json!({
                "fieldPath": "/lateReason",
                "rule": "allowed-when",
                "constraint": {
                    "recordType": record_type,
                    "constraintId": constraint_id,
                    "field": "late-reason",
                },
            })
        };
        let disclosed = named("note", "late-reason.allowed-when");
        let withheld = json!({"fieldPath": "/newReason"});
        let answer = |step: &ValidatedStep, members: &Value| {
            assert_response(
                step,
                StatusCode::UNPROCESSABLE_ENTITY,
                &field_rule_problem(members.clone()),
            )
        };
        assert_eq!(answer(clerk, &disclosed), Ok(()));
        // The clerk reads every rule field, yet a row boundary, a disclosure
        // condition or a change of the note can leave the path of the input.
        assert_eq!(answer(clerk, &withheld), Ok(()));
        // The plan creates this note, so a full reader always gets the rule.
        let creates = suite_step(&suite, "submit-early-note-with-reason");
        assert_eq!(answer(creates, &disclosed), Ok(()));
        // `intake` reads no note, so it gets the path of its input alone.
        assert_eq!(answer(intake, &withheld), Ok(()));
        for (step, members, error) in [
            (intake, &disclosed, FixtureError::ExpectationMismatch),
            (
                clerk,
                &named("other", "late-reason.allowed-when"),
                FixtureError::ExpectationMismatch,
            ),
            (
                clerk,
                &named("note", "kind.allowed-when"),
                FixtureError::ExpectationMismatch,
            ),
            (creates, &withheld, FixtureError::ResponseShapeRefused),
            (
                intake,
                &json!({"fieldPath": "/newReason", "rule": "allowed-when"}),
                FixtureError::ExpectationMismatch,
            ),
            (
                intake,
                &json!({"fieldPath": "/note"}),
                FixtureError::ExpectationMismatch,
            ),
        ] {
            assert_eq!(answer(step, members), Err(error), "{} {members}", step.id);
        }
    }

    /// Units in a hierarchy, with one referencing Record type the mover may
    /// count (`budget-item`) and one it may not (`audit-note`).
    fn hierarchy_move_suite() -> ValidatedFixtureJourneys {
        let reference = json!({
            "id": "unit", "type": "reference", "target": "unit",
            "required": true, "classification": "internal"
        });
        let referencing = |route: &str| {
            json!({
                "primaryDataset": "units", "route": route, "mutationMode": "mutable",
                "classification": "internal", "fields": [reference]
            })
        };
        let project = json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {
                "id": "journey-hierarchy", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://journey-hierarchy.example.test"
            },
            "datasets": {"units": {}},
            "recordTypes": {
                "unit": {
                    "primaryDataset": "units", "route": "units", "mutationMode": "mutable",
                    "classification": "internal",
                    "hierarchy": {"parent": "parent-unit"},
                    "fields": [
                        {"id": "name", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"},
                        {"id": "parent-unit", "type": "reference", "target": "unit", "classification": "internal"}
                    ]
                },
                "budget-item": referencing("budget-items"),
                "audit-note": referencing("audit-notes")
            },
            "actions": {
                "move-unit": {
                    "execution": {"mode": "immediate"},
                    "inputs": [
                        {"id": "moved", "type": "reference", "target": "unit", "required": true, "classification": "internal"},
                        {"id": "parent", "type": "reference", "target": "unit", "required": true, "classification": "internal"}
                    ],
                    "plan": {"type": "fixed", "effects": [{
                        "id": "set-parent", "operation": "patch",
                        "target": {"fromInput": "moved"},
                        "set": {"parent-unit": {"fromInput": "parent"}}
                    }]}
                }
            },
            "accessProfiles": {
                "mover": {
                    "principalClaim": "registry_principal",
                    "requiredScopes": ["units:move"],
                    "requireAccessReason": true,
                    "permissions": {
                        "records": [
                            {
                                "recordType": "unit", "operations": ["create", "get", "patch"],
                                "readableFields": ["name", "parent-unit"],
                                "writableFields": ["name", "parent-unit"],
                                "rowBoundaries": "unrestricted"
                            },
                            {
                                "recordType": "budget-item", "operations": ["list"], "allowCount": true,
                                "readableFields": ["unit"], "rowBoundaries": "unrestricted"
                            },
                            {
                                "recordType": "audit-note", "operations": ["list"],
                                "readableFields": ["unit"], "rowBoundaries": "unrestricted"
                            }
                        ],
                        "actions": [{
                            "action": "move-unit", "operations": ["invoke"],
                            "targets": [{"recordType": "unit", "rowBoundaries": "unrestricted"}]
                        }]
                    }
                }
            }
        });
        let project = parse_project_yaml(&serde_json::to_vec(&project).unwrap())
            .expect("hierarchy project parses");
        let registry = compile_project_with_assets(&project, &[], &[], CompileProfile::Authoring)
            .expect("hierarchy project compiles");
        let step = |id: &str, target: (&str, &str), request: Value, status: u16| {
            let mut step = json!({
                "id": id, "accessProfile": "mover",
                "claims": {"principal": "synthetic-mover", "scopes": ["units:move"]},
                "request": request,
                "expect": {"outcome": "success", "status": status}
            });
            step[target.0] = json!(target.1);
            step
        };
        let unit = ("recordType", "unit");
        let action = ("action", "move-unit");
        let patch = |field: &str, value: Value| {
            json!({
                "type": "patch", "recordCapture": "unit", "etagCapture": "unit",
                "changes": [{"field": field, "value": value}]
            })
        };
        let mut create = step(
            "create-unit",
            unit,
            json!({"type": "create", "data": {"name": "First"}}),
            201,
        );
        create["capture"] = json!("unit");
        let moved = json!({"recordCapture": "unit"});
        let mut conditions = step(
            "read-conditions",
            action,
            json!({"type": "target-conditions", "input": {"moved": moved}}),
            200,
        );
        conditions["capture"] = json!("conditions");
        let journeys = json!({
            "apiVersion": JOURNEYS_API_VERSION,
            "kind": JOURNEYS_KIND,
            "journeys": [{"id": "moves", "steps": [
                create,
                step("rename", unit, patch("name", json!("Renamed")), 200),
                step("patch-parent", unit, patch("parentUnit", moved.clone()), 200),
                conditions,
                step("invoke-move", action, json!({
                    "type": "invoke",
                    "input": {"moved": moved, "parent": moved},
                    "preconditions": {"moved": {"conditionCapture": "conditions"}}
                }), 200),
            ]}]
        });
        validate_fixture_journeys(&serde_json::to_vec(&journeys).unwrap(), &registry)
            .expect("hierarchy journeys validate")
    }

    #[test]
    fn a_hierarchy_move_answer_is_admitted_only_where_the_request_can_move_a_record() {
        let suite = hierarchy_move_suite();
        let id = "123e4567-e89b-12d3-a456-426614174000";
        let record = json!({
            "data": {"recordId": id, "revisionId": "2", "domainData": {"name": "First"}},
            "meta": {"registryId": "journey-hierarchy", "datasetId": "units", "recordTypeId": "unit"}
        });
        let application = json!({"applicationId": id, "action": "move-unit", "results": {}});
        let answer = |step: &str, body: &Value, summary: Value| {
            let mut body = body.clone();
            body["hierarchyMove"] = summary;
            assert_response(suite_step(&suite, step), StatusCode::OK, &body)
        };
        let summary = json!({"movedNodes": 2, "records": {"budget-item": 1}});
        for (step, body) in [("patch-parent", &record), ("invoke-move", &application)] {
            // A write that keeps the parent answers no move.
            assert_response(suite_step(&suite, step), StatusCode::OK, body).unwrap();
            assert_eq!(answer(step, body, summary.clone()), Ok(()), "{step}");
            for refused in [
                json!(null),
                json!({"movedNodes": 2}),
                json!({"movedNodes": -1, "records": {}}),
                json!({"movedNodes": 2, "records": []}),
                json!({"movedNodes": 2, "records": {"budget-item": "1"}}),
                json!({"movedNodes": 2, "records": {"audit-note": 1}}),
                json!({"movedNodes": 2, "records": {}, "closureRows": 4}),
            ] {
                assert_eq!(
                    answer(step, body, refused.clone()),
                    Err(FixtureError::ResponseShapeRefused),
                    "{step} {refused}"
                );
            }
        }
        assert_eq!(
            answer("rename", &record, summary),
            Err(FixtureError::ResponseShapeRefused)
        );
    }

    #[test]
    fn hierarchy_refusals_carry_the_registered_problem_text() {
        for code in [
            ProblemCode::HierarchyCycle,
            ProblemCode::HierarchyMoveTooLarge,
            ProblemCode::HierarchyTooDeep,
        ] {
            assert_eq!(
                problem_contract(code.status(), Some(code.code())),
                Some((code.title(), &[code.description()][..])),
            );
        }
    }

    fn scripted_response(index: usize, mode: ScriptMode) -> Result<Response<Body>, FixtureError> {
        if matches!(mode, ScriptMode::Oversized) {
            return Response::builder()
                .status(200)
                .body(Body::from(vec![b'x'; MAX_RESPONSE_BYTES + 1]))
                .map_err(|_| FixtureError::ExecutionRefused);
        }
        let id = "123e4567-e89b-12d3-a456-426614174000";
        let second = "123e4567-e89b-12d3-a456-426614174001";
        let third = "123e4567-e89b-12d3-a456-426614174002";
        let meta = json!({
            "registryId": "fixture-registry",
            "datasetId": "fixture-registry",
            "recordTypeId": "widget"
        });
        let (status, document, etag) = match index {
            0 => (
                201,
                json!({
                    "data": {
                        "recordId": id,
                        "revisionId": "1",
                        "domainData": {"jurisdiction":"zone-a","label":"first","note":"initial","quantity":1}
                    },
                    "meta": meta
                }),
                Some("\"breg-one\""),
            ),
            1 => (
                200,
                json!({
                    "data": {
                        "recordId": id,
                        "revisionId": "1",
                        "domainData": {"jurisdiction":"zone-a","label":"first","note":"initial","quantity":1}
                    },
                    "meta": meta
                }),
                Some("\"breg-one\""),
            ),
            2 => (
                200,
                json!({
                    "items":[{
                        "recordId": id,
                        "revisionId": "1",
                        "domainData": {"jurisdiction":"zone-a","label":"first","note":"initial","quantity":1}
                    }],
                    "pageInfo":{"nextCursor":null},
                    "meta": meta
                }),
                None,
            ),
            3 => (
                200,
                json!({
                    "data": {
                        "recordId": id,
                        "revisionId": "2",
                        "domainData": {"jurisdiction":"zone-a","label":"first","note":"revised","quantity":1}
                    },
                    "meta": meta
                }),
                Some("\"breg-two\""),
            ),
            4 => (
                200,
                json!({"results":[
                    {"operation":"create","etag":"\"breg-second\"","record":{"recordId":second,"revisionId":"1","domainData":{"jurisdiction":"zone-a","label":"second","quantity":2}}},
                    {"operation":"create","etag":"\"breg-third\"","record":{"recordId":third,"revisionId":"1","domainData":{"jurisdiction":"zone-a","label":"third","quantity":3}}}
                ],"snapshot":"breg1_00000000-0000-4000-8000-000000000003"}),
                None,
            ),
            5 => (
                403,
                json!({
                    "type":"https://id.registrystack.org/problems/registry-breg/profile/not-authorized",
                    "title":"Forbidden",
                    "status":403,
                    "detail":"No access profile admits this caller for this request.",
                    "code": if matches!(mode, ScriptMode::PartialFailure) {
                        "query.invalid"
                    } else {
                        "profile.not-authorized"
                    },
                    "traceId":"11111111111111111111111111111111"
                }),
                None,
            ),
            _ => return Err(FixtureError::ExecutionRefused),
        };
        let mut builder = Response::builder().status(status);
        if let Some(value) = etag {
            builder = builder.header(ETAG, value);
        }
        builder
            .body(Body::from(
                serde_json::to_vec(&document).map_err(|_| FixtureError::ExecutionRefused)?,
            ))
            .map_err(|_| FixtureError::ExecutionRefused)
    }

    #[cfg(all(feature = "runtime", feature = "tooling"))]
    #[tokio::test]
    async fn schema_test_authenticator_accepts_development_marked_token_only_in_development() {
        use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
        use registry_platform_crypto::{
            generate_private_jwk, jws::sign_compact_jws, GeneratedKeyAlgorithm, LocalJwkSigner,
        };
        use std::os::unix::fs::PermissionsExt;

        let project = crate::contract::parse_project_yaml(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .expect("minimal example parses");
        let compiled = crate::compile_project(&project, &[], crate::CompileProfile::Production)
            .expect("minimal example compiles");
        let scratch = tempfile::tempdir().unwrap();
        std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
        let jwks_path = scratch.path().join("jwks");
        std::fs::write(
            &jwks_path,
            serde_json::to_vec(&json!({"keys": [key.public()]})).unwrap(),
        )
        .unwrap();
        std::fs::set_permissions(&jwks_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let signer = LocalJwkSigner::new(key).unwrap();
        let now = chrono::Utc::now().timestamp() as u64;
        let token = sign_compact_jws(
            json!({"typ": "at+jwt"}).as_object().unwrap().clone(),
            &serde_json::to_vec(&json!({
                "iss": "https://issuer.example.com",
                "aud": "urn:breg:local-directory",
                "sub": "editor-1",
                "client_id": "directory-client",
                "scope": "registry:directory:write",
                "registry_principal": "editor-1",
                "registry_purpose": "directory-administration",
                "registry_actor_kind": "service",
                "jurisdiction": "north",
                "registry_posture": "development",
                "iat": now,
                "exp": now + 300,
            }))
            .unwrap(),
            &signer,
        )
        .await
        .unwrap();

        let runtime_yaml = format!(
            r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
logLevel: info
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
identity:
  environment: example
  instanceId: local-directory
  databaseId: local-directory-db
secretProviders:
  file:
    root: {root}
database:
  runtimeUrlRef: secret:file/runtime-database-url
  migrationUrlRef: secret:file/migration-database-url
  pool:
    maximumConnections: 4
  roles:
    migration: breg_migration
    runtime: breg_runtime
package:
  root: /var/lib/breg/package
authentication:
  oidc:
    issuers:
      primary:
        issuer: https://issuer.example.com
        audience: urn:breg:local-directory
        allowedAlgorithm: ES256
        accessTokenType: at+jwt
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: [directory-client]
        maximumTokenLifetimeSeconds: 3600
        leewayMilliseconds: 60000
        jwksSource:
          type: static
          documentRef: secret:file/jwks
  authorityClaims:
    principal: registry_principal
    purpose: registry_purpose
audit:
  hashKeyRef: secret:file/audit-key
  path: /var/log/breg/audit.jsonl
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
"#,
            root = scratch.path().display()
        );

        let dev_config = crate::runtime_config::parse_runtime_config(
            &runtime_yaml,
            DeclaredPosture {
                posture: Posture::Development,
                source: PostureSource::Flag,
            },
        )
        .unwrap();
        let dev_issuers = dev_config.authenticator_issuers().await.unwrap();
        let dev_auth =
            build_schema_test_authenticator(&compiled, &dev_config, dev_issuers).unwrap();
        assert!(
            dev_auth.authenticate(&token).await.is_ok(),
            "development schema-test authenticator must accept development-marked tokens"
        );

        let prod_config = crate::runtime_config::parse_runtime_config(
            &runtime_yaml,
            DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Flag,
            },
        )
        .unwrap();
        let prod_issuers = prod_config.authenticator_issuers().await.unwrap();
        let prod_auth =
            build_schema_test_authenticator(&compiled, &prod_config, prod_issuers).unwrap();
        assert!(
            prod_auth.authenticate(&token).await.is_err(),
            "production schema-test authenticator must refuse development-marked tokens"
        );
    }
}
