// SPDX-License-Identifier: Apache-2.0
//! Authenticated HTTP data workflows for Base Registry Engine.
//!
//! This module owns only ctl-side package inspection, file checkpoints, HTTP
//! dispatch, and the resume policy that drives one durable ingestion run.
//! Data shape and chunking remain in `registry_breg::data`; the run wire
//! contract and its verification remain in `registry_breg_client`.

use std::ffi::OsString;
use std::fs::File;
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use registry_breg::data::{
    execute_export_page_with_dispatch_error, DataError, DataExportCheckpoint,
    DataExportOutputState, DataExportPlan, DataExportResumeState, DataHttpMethod, DataHttpRequest,
    DataHttpResponse, DataImportCheckpoint, DataImportOperation, DataImportPlan, ExportPageError,
    MAX_DATA_EXPORT_PAGE_BYTES, MAX_DATA_HTTP_RESPONSE_BYTES, MAX_DATA_IMPORT_INPUT_BYTES,
};
use registry_breg::package::{inspect_package_integrity, PackageError};
use registry_breg_client::{
    ingestion_prefix_digest, BRegAccessReason, BRegBatchOperation, BRegIngestionBlockedReason,
    BRegIngestionChunk, BRegIngestionChunkReceipt, BRegIngestionError, BRegIngestionRun,
    BRegIngestionRunListQuery, BRegIngestionRunRequest, BRegIngestionRunStatus, BRegProblemCode,
    BaseRegistryClient, BaseRegistryClientConfig, BaseRegistryClientError, BearerToken,
    BREG_INGESTION_CHUNK_ALGORITHM_VERSION,
};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use registry_platform_httputil::client::{
    build_client, OutboundOptions, ServiceBaseUrl, DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT,
};
use registry_platform_httputil::{read_bounded, validate_response_headers, PeerPolicy};
use registry_platform_yaml::{
    ApiVersion, Diagnostic, Document, EnvelopeRule, Expect, FormatSpec, Reader, Report,
    RetiredApiVersion,
};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::safe_path::{SafeDir, SafeEntry, SafePathError};

const MAX_TOKEN_BYTES: u64 = 64 * 1024;
const MAX_CHECKPOINT_BYTES: u64 = 1024 * 1024;
const DATA_HTTP_USER_AGENT: &str = "bregctl-data";
/// The data import state apiVersion `bregctl data import` writes beside its
/// checkpoint.
pub(crate) const IMPORT_STATE_API_VERSION: &str =
    "id.registrystack.org/formats/breg/data-import-state/v2";
/// The data import state kind.
pub(crate) const IMPORT_STATE_KIND: &str = "BRegDataImportState";
/// The data import state format and the header it retired.
pub(crate) const IMPORT_STATE_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: IMPORT_STATE_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(IMPORT_STATE_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: "registry.registrystack.org/bregctl-data/v2",
            replacement: "Finish this import with the bregctl that wrote the state file; this bregctl reads only the state files it writes.",
        }],
    },
    removed_keys: &[],
};
const MAX_ATOMIC_WRITE_TEMP_ATTEMPTS: usize = 16;
/// The longest output tail a resuming export discards. The export appends one
/// bounded page and then publishes the checkpoint that records it, so a run
/// stopped between the two leaves at most one page the checkpoint never
/// recorded. `registry-breg` enforces the page bound this reads. Anything
/// longer did not come from that window.
const MAX_UNCOMMITTED_EXPORT_TAIL_BYTES: u64 = MAX_DATA_EXPORT_PAGE_BYTES as u64;

static DATA_WRITE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub(crate) enum DataLifecycleError {
    PackagePath,
    Package(PackageError),
    Input,
    Output,
    Checkpoint,
    /// The ingestion run is blocked and refuses further chunks. The reason is
    /// the one the run state names, absent only when the run could not be
    /// re-read after the refusal.
    ImportRunBlocked(Option<BRegIngestionBlockedReason>),
    /// The ingestion run was cancelled and refuses new chunks.
    ImportRunCancelled,
    /// The Record type's mutation policy sends the imported operation to a
    /// Proposal.
    ImportProposalRequired,
    /// No ingestion run visible to this caller has the requested identifier.
    IngestionRunNotFound,
    /// The selected access profile does not match the retained run.
    IngestionRunProfileMismatch,
    /// The retained run is already terminal and cannot be cancelled.
    IngestionRunNotOpen,
    /// The service refused to create the run on a failed precondition. For a
    /// plan through an `import` grant that means no open import authority
    /// admits it; `through_import` says which hint the operator needs.
    IngestionRunPrecondition {
        through_import: bool,
    },
    BRegUrl,
    Token,
    AccessReason,
    AccessReasonRequired,
    Runtime,
    Transport,
    DevelopmentPeer,
    Data(DataError),
    /// The export output file and its checkpoint file were not both present.
    ExportPair(ExportPairState),
    /// The shared reader refused the import state file; the report carries
    /// its diagnostics unchanged.
    ImportStateDocument(Report),
}

/// Which half of an export's output and checkpoint pair is missing.
///
/// An export reserves the empty output first and publishes its first
/// checkpoint second, so a run stopped between the two leaves a zero-byte
/// output with no checkpoint. Neither half carries the other's state, so the
/// rerun refuses and names the file the operator has to deal with.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ExportPairState {
    /// The output exists and its checkpoint does not.
    CheckpointMissing,
    /// The checkpoint exists and its output does not.
    OutputMissing,
}

pub(crate) struct DataValidateRequest<'a> {
    pub package: &'a Path,
    pub entity: &'a str,
    pub operation: DataImportOperation,
    pub profile: &'a str,
    pub input: &'a Path,
}

pub(crate) struct DataImportRequest<'a> {
    pub package: &'a Path,
    pub breg_url: &'a str,
    pub access_token_file: &'a Path,
    pub access_reason_file: Option<&'a Path>,
    pub entity: &'a str,
    pub operation: DataImportOperation,
    pub profile: &'a str,
    pub input: &'a Path,
    pub checkpoint: &'a Path,
    pub max_chunks: Option<u64>,
}

pub(crate) struct DataExportRequest<'a> {
    pub package: &'a Path,
    pub breg_url: &'a str,
    pub access_token_file: &'a Path,
    pub entity: &'a str,
    pub profile: &'a str,
    pub fields: &'a [String],
    pub output: &'a Path,
    pub checkpoint: &'a Path,
    pub max_pages: Option<u64>,
}

pub(crate) struct DataRunListRequest<'a> {
    pub breg_url: &'a str,
    pub access_token_file: &'a Path,
    pub access_reason_file: Option<&'a Path>,
    /// The Record type's authored API route, for example `households`.
    pub record_route: &'a str,
    pub profile: &'a str,
    pub status: Option<BRegIngestionRunStatus>,
    pub input_digest: Option<&'a str>,
    pub cursor: Option<&'a str>,
    pub limit: u32,
}

pub(crate) struct DataRunCancelRequest<'a> {
    pub breg_url: &'a str,
    pub access_token_file: &'a Path,
    pub access_reason_file: Option<&'a Path>,
    /// The Record type's authored API route, for example `households`.
    pub record_route: &'a str,
    pub profile: &'a str,
    pub run_id: Uuid,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DataRunListOutcome {
    pub record_route: String,
    pub profile_id: String,
    pub runs: Vec<BRegIngestionRun>,
    pub has_more: bool,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DataRunCancelOutcome {
    pub record_route: String,
    pub profile_id: String,
    pub run: BRegIngestionRun,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct DataValidateOutcome {
    pub package_revision: String,
    pub schema_fingerprint: String,
    pub entity_id: String,
    pub profile_id: String,
    pub operation: DataImportOperation,
    pub input_length: u64,
    /// SHA-256 of the raw input bytes: the digest an import authority pins.
    pub input_digest: String,
    pub item_count: u64,
    pub chunk_count: usize,
    pub maximum_items: u16,
    pub maximum_bytes: u32,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct DataImportOutcome {
    pub package_revision: String,
    pub schema_fingerprint: String,
    pub entity_id: String,
    pub profile_id: String,
    pub operation: DataImportOperation,
    pub run_id: String,
    pub input_length: u64,
    pub item_count: u64,
    pub completed_chunk_count: u64,
    pub committed_items: u64,
    pub complete: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct DataExportOutcome {
    pub package_revision: String,
    pub schema_fingerprint: String,
    pub entity_id: String,
    pub profile_id: String,
    pub requested_fields: Vec<String>,
    pub completed_page_count: u64,
    pub record_count: u64,
    pub output_length: u64,
    pub complete: bool,
}

/// The state file that names the ingestion run an import drives. The shared
/// reader checks and removes the header before the members are decoded, so
/// the header members are written from the format and never read.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ImportState {
    #[serde(skip_deserializing, default = "import_state_api_version")]
    api_version: String,
    #[serde(skip_deserializing, default = "import_state_kind")]
    kind: String,
    package_revision: String,
    schema_fingerprint: String,
    entity_id: String,
    operation: DataImportOperation,
    profile_id: String,
    input_digest: String,
    import_id: String,
    run_id: String,
}

impl ImportState {
    /// The package revision and schema fingerprint the run was planned
    /// against. The service blocks a run whose rules an activation changed,
    /// so a run it keeps open resumes under this binding although the
    /// package at hand is a later one.
    fn planned_binding(&self) -> (&str, &str) {
        (&self.package_revision, &self.schema_fingerprint)
    }
}

pub(crate) fn validate_import(
    request: DataValidateRequest<'_>,
) -> Result<DataValidateOutcome, DataLifecycleError> {
    let inspected = inspect_data_package(request.package)?;
    let input = read_bounded_regular(request.input, MAX_DATA_IMPORT_INPUT_BYTES as u64)
        .map_err(|_| DataLifecycleError::Input)?;
    let plan = DataImportPlan::from_jsonl(
        inspected.registry(),
        request.entity,
        request.operation,
        request.profile,
        &input,
    )
    .map_err(DataLifecycleError::Data)?;
    Ok(DataValidateOutcome {
        package_revision: inspected.package_revision,
        schema_fingerprint: inspected.schema_fingerprint,
        entity_id: plan.entity_id().to_owned(),
        profile_id: plan.profile_id().to_owned(),
        operation: plan.operation(),
        input_length: plan.input_length(),
        input_digest: plan.input_digest().to_owned(),
        item_count: plan.item_count(),
        chunk_count: plan.chunks().len(),
        maximum_items: plan.maximum_items(),
        maximum_bytes: plan.maximum_bytes(),
    })
}

pub(crate) fn run_import(
    posture: registry_platform_config::DeclaredPosture,
    request: DataImportRequest<'_>,
) -> Result<DataImportOutcome, DataLifecycleError> {
    let access_reason = read_ingestion_access_reason(request.access_reason_file)?;
    let inspected = inspect_data_package(request.package)?;
    let input = read_bounded_regular(request.input, MAX_DATA_IMPORT_INPUT_BYTES as u64)
        .map_err(|_| DataLifecycleError::Input)?;
    let plan = DataImportPlan::from_jsonl(
        inspected.registry(),
        request.entity,
        request.operation,
        request.profile,
        &input,
    )
    .map_err(DataLifecycleError::Data)?;
    if request.max_chunks == Some(0) {
        return Err(DataLifecycleError::Data(DataError::InvalidBinding));
    }
    let breg_url = parse_breg_url(request.breg_url)?;
    let token = read_access_token(request.access_token_file)?;
    let entity_route = ingestion_entity_route(&inspected, &plan)?;
    let client = ingestion_client(&breg_url, &token, crate::peer_policy(posture))?;
    drop(token);
    let drive = IngestionDrive {
        plan: &plan,
        inspected: &inspected,
        input: &input,
        client: &client,
        entity_route,
        access_reason: access_reason.as_ref(),
        runtime: data_runtime()?,
    };
    let destinations = ImportDestinations::resolve(request.checkpoint)?;
    let mut started = load_or_start_ingestion(&drive, destinations)?;
    submit_ingestion_chunks(&drive, &mut started, request.max_chunks)
}

/// List the ingestion runs visible to the authenticated creator and bound
/// access context. The caller supplies the Record type API route directly;
/// this recovery command does not resolve authoring ids or package metadata.
pub(crate) fn list_ingestion_runs(
    posture: registry_platform_config::DeclaredPosture,
    request: DataRunListRequest<'_>,
) -> Result<DataRunListOutcome, DataLifecycleError> {
    let access_reason = read_ingestion_access_reason(request.access_reason_file)?;
    let base = parse_breg_url(request.breg_url)?;
    let token = read_access_token(request.access_token_file)?;
    let client = ingestion_client(&base, &token, crate::peer_policy(posture))?;
    drop(token);
    let mut query = BRegIngestionRunListQuery::default()
        .access_profile(request.profile)
        .map_err(|_| DataLifecycleError::Data(DataError::InvalidBinding))?
        .limit(request.limit)
        .map_err(|_| DataLifecycleError::Data(DataError::InvalidBinding))?;
    if let Some(status) = request.status {
        query = query.status(status);
    }
    if let Some(input_digest) = request.input_digest {
        query = query
            .input_digest(input_digest)
            .map_err(|_| DataLifecycleError::Data(DataError::InvalidBinding))?;
    }
    if let Some(cursor) = request.cursor {
        query = query
            .cursor(cursor)
            .map_err(|_| DataLifecycleError::Data(DataError::InvalidBinding))?;
    }
    let page = data_runtime()?
        .block_on(client.list_ingestion_runs_with_access_reason(
            request.record_route,
            &query,
            access_reason.as_ref(),
        ))
        .map_err(map_run_recovery_client_error)?
        .value;
    Ok(DataRunListOutcome {
        record_route: request.record_route.to_owned(),
        profile_id: request.profile.to_owned(),
        runs: page.runs().to_vec(),
        has_more: page.has_more(),
        next_cursor: page.next_cursor().map(str::to_owned),
    })
}

/// Cancel one creator-visible run through the maintained Rust client. The
/// service retains committed rows and receipts and enforces the run's bound
/// access context and task grant.
pub(crate) fn cancel_ingestion_run(
    posture: registry_platform_config::DeclaredPosture,
    request: DataRunCancelRequest<'_>,
) -> Result<DataRunCancelOutcome, DataLifecycleError> {
    let access_reason = read_ingestion_access_reason(request.access_reason_file)?;
    let base = parse_breg_url(request.breg_url)?;
    let token = read_access_token(request.access_token_file)?;
    let client = ingestion_client(&base, &token, crate::peer_policy(posture))?;
    drop(token);
    let run = data_runtime()?
        .block_on(client.cancel_ingestion_run_with_access_reason(
            request.record_route,
            request.run_id,
            Some(request.profile),
            access_reason.as_ref(),
        ))
        .map_err(map_run_recovery_client_error)?
        .value;
    Ok(DataRunCancelOutcome {
        record_route: request.record_route.to_owned(),
        profile_id: request.profile.to_owned(),
        run,
    })
}

/// The fixed context every ingestion exchange of one import acts through: the
/// compiled plan, the package binding it was checked against, the complete
/// source input the chunk digests name, the maintained client, and the single
/// runtime the synchronous command drives it on.
struct IngestionDrive<'a> {
    plan: &'a DataImportPlan,
    inspected: &'a InspectedDataPackage,
    input: &'a [u8],
    client: &'a BaseRegistryClient,
    entity_route: &'a str,
    access_reason: Option<&'a BRegAccessReason>,
    runtime: tokio::runtime::Runtime,
}

impl IngestionDrive<'_> {
    fn create_run(
        &self,
        request: &BRegIngestionRunRequest,
    ) -> Result<BRegIngestionRun, DataLifecycleError> {
        let created = self
            .runtime
            .block_on(self.client.create_ingestion_run_with_access_reason(
                self.entity_route,
                request,
                self.access_reason,
            ))
            .map_err(|error| match error {
                BaseRegistryClientError::Problem {
                    code: BRegProblemCode::PreconditionFailed,
                    ..
                } => DataLifecycleError::IngestionRunPrecondition {
                    through_import: self.plan.through_import(),
                },
                error => map_ingestion_client_error(error),
            })?;
        Ok(created.value)
    }

    fn read_run(&self, run_id: Uuid) -> Result<BRegIngestionRun, DataLifecycleError> {
        // The reread selects the plan's profile explicitly: an entity with
        // several batch-capable profiles must not fall back to the route
        // default and lose the run it is resuming.
        let run = self
            .runtime
            .block_on(self.client.read_ingestion_run_with_access_reason(
                self.entity_route,
                run_id,
                Some(self.plan.profile_id()),
                self.access_reason,
            ))
            .map_err(map_ingestion_client_error)?;
        Ok(run.value)
    }

    /// Submit one chunk under the run's announced access profile, returning
    /// the client's own error so the caller can decide whether the exchange
    /// may have committed before mapping it.
    fn submit_chunk(
        &self,
        run_id: Uuid,
        chunk: &BRegIngestionChunk,
    ) -> Result<registry_breg_client::BRegIngestionChunkSubmission, BaseRegistryClientError> {
        self.runtime
            .block_on(self.client.submit_ingestion_chunk_with_access_reason(
                self.entity_route,
                run_id,
                chunk,
                self.plan.profile_id(),
                self.access_reason,
            ))
            .map(|submission| submission.value)
    }
}

/// One import run after its files and its server-side run agree: the resolved
/// destinations, the sidecar binding, the server's run state, and the local
/// checkpoint advanced to the chunk the run expects next.
struct StartedIngestion {
    destinations: ImportDestinations,
    state: ImportState,
    run: BRegIngestionRun,
    checkpoint: DataImportCheckpoint,
}

/// Build the maintained Base Registry Engine client the ingestion-run surface
/// travels on. It reuses the platform-hardened transport the raw data client
/// uses, so redirects, ambient proxies, and unbounded reads stay refused.
fn ingestion_client(
    base: &ServiceBaseUrl,
    token: &str,
    peer_policy: PeerPolicy,
) -> Result<BaseRegistryClient, DataLifecycleError> {
    let config = BaseRegistryClientConfig::new(base.as_url().clone(), peer_policy)
        .with_attempt_timeout(DEFAULT_REQUEST_TIMEOUT)
        .with_connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .with_user_agent(DATA_HTTP_USER_AGENT);
    let client = BaseRegistryClient::new(config).map_err(|_| DataLifecycleError::BRegUrl)?;
    let token = BearerToken::new(token).map_err(|_| DataLifecycleError::Token)?;
    Ok(client.with_bearer_token(token))
}

/// The entity's URL route segment its ingestion-run routes live under.
fn ingestion_entity_route<'a>(
    inspected: &'a InspectedDataPackage,
    plan: &DataImportPlan,
) -> Result<&'a str, DataLifecycleError> {
    inspected
        .registry()
        .entities()
        .get(plan.entity_id())
        .map(|entity| entity.route.as_str())
        .ok_or(DataLifecycleError::Data(DataError::InvalidBinding))
}

/// The one-shot batch operation every chunk's items carry.
fn ingestion_operation(operation: DataImportOperation) -> BRegBatchOperation {
    match operation {
        DataImportOperation::Create => BRegBatchOperation::Create,
        DataImportOperation::Patch => BRegBatchOperation::Patch,
    }
}

/// The canonical run identifier the sidecar binds the import to.
fn parse_ingestion_run_id(state: &ImportState) -> Result<Uuid, DataLifecycleError> {
    Uuid::parse_str(&state.run_id)
        .ok()
        .filter(|identifier| identifier.to_string() == state.run_id)
        .ok_or(DataLifecycleError::Checkpoint)
}

/// Announce the whole input once: the binding the run pins, the counts
/// `data validate` reports, and the chunking algorithm the plan used.
fn announce_ingestion_run(
    plan: &DataImportPlan,
    inspected: &InspectedDataPackage,
) -> Result<BRegIngestionRunRequest, DataLifecycleError> {
    let chunk_count = u64::try_from(plan.chunks().len())
        .map_err(|_| DataLifecycleError::Data(DataError::InvalidBinding))?;
    BRegIngestionRunRequest::builder()
        .operation(ingestion_operation(plan.operation()))
        .profile(plan.profile_id())
        .map_err(map_ingestion_error)?
        .package_revision(inspected.package_revision.clone())
        .map_err(map_ingestion_error)?
        .schema_fingerprint(inspected.schema_fingerprint.clone())
        .map_err(map_ingestion_error)?
        .input_digest(plan.input_digest())
        .map_err(map_ingestion_error)?
        .input_length(plan.input_length())
        .item_count(plan.item_count())
        .map_err(map_ingestion_error)?
        .chunk_count(chunk_count)
        .map_err(map_ingestion_error)?
        .chunk_algorithm_version(BREG_INGESTION_CHUNK_ALGORITHM_VERSION)
        .map_err(map_ingestion_error)?
        .build()
        .map_err(map_ingestion_error)
}

/// Encode one chunk submission from the plan: the chunk's canonical batch
/// items, the digest they hash to, and the digest of the complete raw input
/// through the end of the chunk. The derived digest must equal the digest the
/// plan derived, which proves the two chunk derivations agree.
fn encode_ingestion_chunk(
    plan: &DataImportPlan,
    input: &[u8],
    chunk_index: u64,
) -> Result<BRegIngestionChunk, DataLifecycleError> {
    let index = usize::try_from(chunk_index)
        .map_err(|_| DataLifecycleError::Data(DataError::InvalidBinding))?;
    let chunk = plan
        .chunks()
        .get(index)
        .ok_or(DataLifecycleError::Data(DataError::InvalidBinding))?;
    let body = parse_json_strict(chunk.canonical_body())
        .map_err(|_| DataLifecycleError::Data(DataError::InvalidResponse))?;
    let items = body
        .get("items")
        .and_then(|items| items.as_array())
        .cloned()
        .ok_or(DataLifecycleError::Data(DataError::InvalidResponse))?;
    let end = usize::try_from(chunk.next_byte_offset())
        .map_err(|_| DataLifecycleError::Data(DataError::InvalidResponse))?;
    let prefix = input
        .get(..end)
        .ok_or(DataLifecycleError::Data(DataError::InvalidResponse))?;
    let encoded = BRegIngestionChunk::new(chunk_index, items, ingestion_prefix_digest(prefix))
        .map_err(map_ingestion_error)?;
    if encoded.digest() != chunk.digest() {
        return Err(DataLifecycleError::Data(DataError::InvalidResponse));
    }
    Ok(encoded)
}

/// The committed boundary the plan implies at `next_chunk_index`: the item
/// count and raw-input prefix digest a run that committed exactly those chunks
/// reports. The empty boundary is the SHA-256 of no bytes.
fn expected_ingestion_commitment(
    plan: &DataImportPlan,
    input: &[u8],
    next_chunk_index: u64,
) -> Result<(u64, String), DataLifecycleError> {
    if next_chunk_index == 0 {
        return Ok((0, ingestion_prefix_digest(&[])));
    }
    let index = usize::try_from(next_chunk_index - 1)
        .map_err(|_| DataLifecycleError::Data(DataError::InvalidResponse))?;
    let chunk = plan
        .chunks()
        .get(index)
        .ok_or(DataLifecycleError::Data(DataError::InvalidResponse))?;
    let end = usize::try_from(chunk.next_byte_offset())
        .map_err(|_| DataLifecycleError::Data(DataError::InvalidResponse))?;
    let prefix = input
        .get(..end)
        .ok_or(DataLifecycleError::Data(DataError::InvalidResponse))?;
    Ok((chunk.item_range().end, ingestion_prefix_digest(prefix)))
}

/// The run must still describe exactly this import: every announced binding,
/// and the committed boundary the plan implies where the run stands. A run
/// that disagrees is never resumed, because its committed chunks cannot be
/// replayed against this source.
fn validate_ingestion_run(
    run: &BRegIngestionRun,
    plan: &DataImportPlan,
    (package_revision, schema_fingerprint): (&str, &str),
    input: &[u8],
) -> Result<(), DataLifecycleError> {
    let chunk_count = u64::try_from(plan.chunks().len())
        .map_err(|_| DataLifecycleError::Data(DataError::InvalidBinding))?;
    let (committed_items, committed_prefix_digest) =
        expected_ingestion_commitment(plan, input, run.next_chunk_index())?;
    if run.record_type() != plan.entity_id()
        || run.profile_id() != plan.profile_id()
        || run.package_revision() != package_revision
        || run.schema_fingerprint() != schema_fingerprint
        || run.operation() != ingestion_operation(plan.operation())
        || run.input_digest() != plan.input_digest()
        || run.input_length() != plan.input_length()
        || run.item_count() != plan.item_count()
        || run.chunk_count() != chunk_count
        || run.chunk_algorithm_version() != BREG_INGESTION_CHUNK_ALGORITHM_VERSION
        || run.maximum_items() != u64::from(plan.maximum_items())
        || run.maximum_bytes() != u64::from(plan.maximum_bytes())
        || run.committed_items() != committed_items
        || run.committed_prefix_digest() != committed_prefix_digest
    {
        return Err(DataLifecycleError::Data(DataError::CheckpointMismatch));
    }
    Ok(())
}

/// Rebuild the local checkpoint for the chunk boundary the server committed
/// through. The server's nextChunkIndex is the only authority over progress:
/// a local file that lags or leads it is replaced, never trusted.
fn checkpoint_committed_to(
    plan: &DataImportPlan,
    state: &ImportState,
    next_chunk_index: u64,
) -> Result<DataImportCheckpoint, DataLifecycleError> {
    let chunk_count = u64::try_from(plan.chunks().len())
        .map_err(|_| DataLifecycleError::Data(DataError::InvalidBinding))?;
    if next_chunk_index > chunk_count {
        return Err(DataLifecycleError::Data(DataError::InvalidResponse));
    }
    let mut checkpoint = start_checkpoint_from_state(plan, state)?;
    for chunk_index in 0..next_chunk_index {
        checkpoint
            .commit_chunk(
                plan,
                &state.package_revision,
                &state.schema_fingerprint,
                chunk_index,
                &state.import_id,
            )
            .map_err(DataLifecycleError::Data)?;
    }
    Ok(checkpoint)
}

/// Load or create the durable ingestion run an import drives.
///
/// The sidecar names the run; the server owns the committed boundary. A rerun
/// re-reads the run and rebuilds the local checkpoint from the server's
/// nextChunkIndex whenever the two disagree. A v1 sidecar names no run and is
/// refused rather than upgraded, because resuming its committed items under a
/// fresh run id would duplicate mutations.
fn load_or_start_ingestion(
    drive: &IngestionDrive<'_>,
    destinations: ImportDestinations,
) -> Result<StartedIngestion, DataLifecycleError> {
    let checkpoint_exists = destinations
        .checkpoint
        .exists()
        .map_err(|_| DataLifecycleError::Checkpoint)?;
    let state_exists = destinations
        .state
        .exists()
        .map_err(|_| DataLifecycleError::Checkpoint)?;
    if !state_exists {
        if checkpoint_exists {
            // A checkpoint without its sidecar names no run to resume.
            return Err(DataLifecycleError::Checkpoint);
        }
        return start_new_ingestion(drive, destinations);
    }
    let state = read_import_state(&destinations.state, &destinations.state_file, drive.plan)?;
    let run_id = parse_ingestion_run_id(&state)?;
    let run = drive.read_run(run_id)?;
    validate_ingestion_run(&run, drive.plan, state.planned_binding(), drive.input)?;
    let checkpoint = if checkpoint_exists {
        let bytes = read_bounded_entry(&destinations.checkpoint, MAX_CHECKPOINT_BYTES)
            .map_err(|_| DataLifecycleError::Checkpoint)?;
        let _ = DataImportCheckpoint::from_json(
            &destinations.checkpoint_file,
            &bytes,
            drive.plan,
            &state.package_revision,
            &state.schema_fingerprint,
            &state.import_id,
        )
        .map_err(DataLifecycleError::Data)?;
        checkpoint_committed_to(drive.plan, &state, run.next_chunk_index())?
    } else {
        checkpoint_committed_to(drive.plan, &state, run.next_chunk_index())?
    };
    // The rebuilt checkpoint is what the server's boundary says, so publish it
    // now: the file pair agrees with the run even when no chunk follows this
    // load, and a concurrent rerun that won the write leaves equivalent bytes.
    if checkpoint_exists {
        publish_import_checkpoint(&destinations.checkpoint, &checkpoint)?;
    } else {
        let checkpoint_bytes = checkpoint
            .canonical_json()
            .map_err(DataLifecycleError::Data)?;
        write_atomic_create_new_entry(&destinations.checkpoint, &checkpoint_bytes)
            .map_err(|_| DataLifecycleError::Checkpoint)?;
    }
    Ok(StartedIngestion {
        destinations,
        state,
        run,
        checkpoint,
    })
}

/// Create a run for a first import and publish the sidecar that names it. The
/// sidecar publishes first, so a checkpoint can never exist without the run it
/// belongs to. A run whose sidecar publication failed stays open with no
/// chunks, commits nothing, and is named by no file; a run whose checkpoint
/// publication failed is resumed through the sidecar that did publish.
fn start_new_ingestion(
    drive: &IngestionDrive<'_>,
    destinations: ImportDestinations,
) -> Result<StartedIngestion, DataLifecycleError> {
    let request = announce_ingestion_run(drive.plan, drive.inspected)?;
    let run = drive.create_run(&request)?;
    let binding = (
        drive.inspected.package_revision.as_str(),
        drive.inspected.schema_fingerprint.as_str(),
    );
    validate_ingestion_run(&run, drive.plan, binding, drive.input)?;
    if run.status() != BRegIngestionRunStatus::Open || run.next_chunk_index() != 0 {
        return Err(DataLifecycleError::Data(DataError::InvalidResponse));
    }
    let checkpoint = DataImportCheckpoint::start(
        drive.plan,
        &drive.inspected.package_revision,
        &drive.inspected.schema_fingerprint,
    )
    .map_err(DataLifecycleError::Data)?;
    let state = import_state_for_checkpoint(
        drive.plan,
        drive.inspected,
        &checkpoint,
        &run.run_id().to_string(),
    );
    let state_bytes = canonical_import_state(&state)?;
    let checkpoint_bytes = checkpoint
        .canonical_json()
        .map_err(DataLifecycleError::Data)?;
    write_atomic_create_new_entry(&destinations.state, &state_bytes)
        .map_err(|_| DataLifecycleError::Checkpoint)?;
    write_atomic_create_new_entry(&destinations.checkpoint, &checkpoint_bytes)
        .map_err(|_| DataLifecycleError::Checkpoint)?;
    Ok(StartedIngestion {
        destinations,
        state,
        run,
        checkpoint,
    })
}

/// How one chunk submission resolved after a lost or refused answer.
enum RecoveredSubmission {
    /// The server answered for the chunk that was sent.
    Answered(BRegIngestionRun),
    /// The server committed past the chunk and only the answer was lost; the
    /// retained receipt stays on the server.
    CommittedWithoutAnswer(BRegIngestionRun),
}

/// Submit chunks until the run completes, the operator budget is spent, or the
/// run refuses further chunks. Every commit is adopted from the server's
/// returned run state, and the local checkpoint advances only after it.
fn submit_ingestion_chunks(
    drive: &IngestionDrive<'_>,
    started: &mut StartedIngestion,
    max_chunks: Option<u64>,
) -> Result<DataImportOutcome, DataLifecycleError> {
    let run_id = parse_ingestion_run_id(&started.state)?;
    let mut submitted = 0u64;
    let max_chunks = max_chunks.unwrap_or(u64::MAX);
    while !started.run.complete() && submitted < max_chunks {
        match started.run.status() {
            BRegIngestionRunStatus::Open => {}
            BRegIngestionRunStatus::Blocked => {
                return Err(DataLifecycleError::ImportRunBlocked(
                    started.run.blocked_reason(),
                ));
            }
            BRegIngestionRunStatus::Cancelled => {
                return Err(DataLifecycleError::ImportRunCancelled);
            }
            BRegIngestionRunStatus::Complete => break,
        }
        let chunk_index = started.run.next_chunk_index();
        let chunk = encode_ingestion_chunk(drive.plan, drive.input, chunk_index)?;
        let recovered = match drive.submit_chunk(run_id, &chunk) {
            Ok(submission) => {
                validate_ingestion_receipt(submission.receipt(), &chunk)?;
                RecoveredSubmission::Answered(submission.run().clone())
            }
            Err(error) => {
                recover_lost_submission(drive, &started.state, chunk_index, &chunk, error)?
            }
        };
        let run = match recovered {
            RecoveredSubmission::Answered(run) => run,
            RecoveredSubmission::CommittedWithoutAnswer(run) => run,
        };
        if run.run_id() != run_id || run.next_chunk_index() <= chunk_index {
            return Err(DataLifecycleError::Data(DataError::InvalidResponse));
        }
        adopt_ingestion_run(drive, started, run)?;
        submitted = submitted
            .checked_add(1)
            .ok_or(DataLifecycleError::Checkpoint)?;
    }
    Ok(ingestion_outcome(drive, started))
}

/// Recover one chunk submission whose answer was lost or was refused as
/// run-not-open. The exchange may or may not have committed, so the run is
/// re-read: a run still expecting this chunk gets the exact chunk bytes again,
/// a run that moved past it is adopted, and a chunk is never skipped and never
/// sent as a different chunk than the run names.
fn recover_lost_submission(
    drive: &IngestionDrive<'_>,
    state: &ImportState,
    chunk_index: u64,
    chunk: &BRegIngestionChunk,
    error: BaseRegistryClientError,
) -> Result<RecoveredSubmission, DataLifecycleError> {
    let run_id = parse_ingestion_run_id(state)?;
    // A transport failure and a service-unavailable answer both leave the
    // chunk's commit state unknown: the service may have committed before
    // the answer was lost. A run-not-open refusal likewise means the next
    // request observed a checkpoint this request may have moved. All three
    // resolve through the run state, never through a blind resubmission.
    let run_may_have_committed = matches!(
        error,
        BaseRegistryClientError::Transport { .. }
            | BaseRegistryClientError::Problem {
                code: BRegProblemCode::ServiceUnavailable,
                ..
            }
            | BaseRegistryClientError::Problem {
                code: BRegProblemCode::IngestionRunNotOpen,
                ..
            }
    );
    if matches!(
        error,
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::IngestionRunBlocked,
            ..
        }
    ) {
        return Err(blocked_run_reason(drive, run_id));
    }
    if !run_may_have_committed {
        return Err(map_ingestion_client_error(error));
    }
    let run = drive.read_run(run_id)?;
    validate_ingestion_run(&run, drive.plan, state.planned_binding(), drive.input)?;
    if run.status() == BRegIngestionRunStatus::Open && run.next_chunk_index() == chunk_index {
        let replayed = drive
            .submit_chunk(run_id, chunk)
            .map_err(map_ingestion_client_error)?;
        return Ok(RecoveredSubmission::Answered(replayed.run().clone()));
    }
    match run.status() {
        BRegIngestionRunStatus::Blocked => {
            Err(DataLifecycleError::ImportRunBlocked(run.blocked_reason()))
        }
        BRegIngestionRunStatus::Cancelled => Err(DataLifecycleError::ImportRunCancelled),
        BRegIngestionRunStatus::Open | BRegIngestionRunStatus::Complete
            if run.next_chunk_index() > chunk_index =>
        {
            Ok(RecoveredSubmission::CommittedWithoutAnswer(run))
        }
        _ => Err(DataLifecycleError::Data(DataError::InvalidResponse)),
    }
}

/// A chunk refused because its run is blocked carries no cause, so the run is
/// read once to name it. The refusal stands whatever the read returns; a
/// failed read leaves the reason unnamed rather than replacing the refusal.
fn blocked_run_reason(drive: &IngestionDrive<'_>, run_id: Uuid) -> DataLifecycleError {
    let reason = drive
        .read_run(run_id)
        .ok()
        .filter(|run| run.status() == BRegIngestionRunStatus::Blocked)
        .and_then(|run| run.blocked_reason());
    DataLifecycleError::ImportRunBlocked(reason)
}

/// The receipt must name the chunk that was sent: index and digest both.
fn validate_ingestion_receipt(
    receipt: &BRegIngestionChunkReceipt,
    chunk: &BRegIngestionChunk,
) -> Result<(), DataLifecycleError> {
    if receipt.chunk_index() != chunk.chunk_index() || receipt.digest() != chunk.digest() {
        return Err(DataLifecycleError::Data(DataError::InvalidResponse));
    }
    Ok(())
}

/// Adopt server run state as the commit record: the binding and committed
/// boundary must still describe this import, the local checkpoint is rebuilt
/// to the chunk the server expects next, and the rebuild is published through
/// the destination the run resolved.
fn adopt_ingestion_run(
    drive: &IngestionDrive<'_>,
    started: &mut StartedIngestion,
    run: BRegIngestionRun,
) -> Result<(), DataLifecycleError> {
    validate_ingestion_run(
        &run,
        drive.plan,
        started.state.planned_binding(),
        drive.input,
    )?;
    started.checkpoint =
        checkpoint_committed_to(drive.plan, &started.state, run.next_chunk_index())?;
    publish_import_checkpoint(&started.destinations.checkpoint, &started.checkpoint)?;
    started.run = run;
    Ok(())
}

/// Report the import from the server's own run state, which is the commit
/// record the whole run maintained.
fn ingestion_outcome(drive: &IngestionDrive<'_>, started: &StartedIngestion) -> DataImportOutcome {
    DataImportOutcome {
        package_revision: started.state.package_revision.clone(),
        schema_fingerprint: started.state.schema_fingerprint.clone(),
        entity_id: drive.plan.entity_id().to_owned(),
        profile_id: drive.plan.profile_id().to_owned(),
        operation: drive.plan.operation(),
        run_id: started.state.run_id.clone(),
        input_length: drive.plan.input_length(),
        item_count: drive.plan.item_count(),
        completed_chunk_count: started.run.next_chunk_index(),
        committed_items: started.run.committed_items(),
        complete: started.run.complete(),
    }
}

/// A value-free reason an ingestion-run request could not be encoded.
fn map_ingestion_error(error: BRegIngestionError) -> DataLifecycleError {
    match error {
        BRegIngestionError::EmptyChunk
        | BRegIngestionError::InvalidItem
        | BRegIngestionError::BodyEncoding => DataLifecycleError::Data(DataError::InvalidItem),
        BRegIngestionError::RetiredRecordIdentifier => {
            DataLifecycleError::Data(DataError::RetiredRecordIdentifier)
        }
        BRegIngestionError::BodyTooLarge => DataLifecycleError::Data(DataError::ItemTooLarge),
        BRegIngestionError::InvalidDigest
        | BRegIngestionError::UnsupportedChunkAlgorithm
        | BRegIngestionError::InvalidBinding => DataLifecycleError::Data(DataError::InvalidBinding),
        BRegIngestionError::InvalidResponse | BRegIngestionError::ErasedReceipt => {
            DataLifecycleError::Data(DataError::InvalidResponse)
        }
        _ => DataLifecycleError::Data(DataError::InvalidBinding),
    }
}

/// A value-free reason one ingestion-run exchange failed. The client's errors
/// carry no request values, so they map without redaction.
fn map_ingestion_client_error(error: BaseRegistryClientError) -> DataLifecycleError {
    match error {
        BaseRegistryClientError::Transport { .. } => DataLifecycleError::Transport,
        BaseRegistryClientError::Configuration { .. } => DataLifecycleError::BRegUrl,
        BaseRegistryClientError::Token(_) => DataLifecycleError::Token,
        BaseRegistryClientError::InvalidRequest { .. } => {
            DataLifecycleError::Data(DataError::InvalidBinding)
        }
        BaseRegistryClientError::Protocol { .. } => {
            DataLifecycleError::Data(DataError::InvalidResponse)
        }
        BaseRegistryClientError::DevelopmentPeer => DataLifecycleError::DevelopmentPeer,
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::RequestAccessReasonRequired,
            ..
        } => DataLifecycleError::AccessReasonRequired,
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::IngestionRunBlocked,
            ..
        } => DataLifecycleError::ImportRunBlocked(None),
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::MutationProposalRequired,
            ..
        } => DataLifecycleError::ImportProposalRequired,
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::AuthenticationRefused,
            ..
        } => DataLifecycleError::Token,
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::ResourceNotFound,
            ..
        } => DataLifecycleError::Checkpoint,
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::IngestionChunkMismatch,
            ..
        } => DataLifecycleError::Data(DataError::CheckpointMismatch),
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::RequestInvalid,
            ..
        } => DataLifecycleError::Data(DataError::InvalidBinding),
        BaseRegistryClientError::Problem {
            code:
                BRegProblemCode::ServiceUnavailable
                | BRegProblemCode::RuntimeNotReady
                | BRegProblemCode::SourceUnavailable
                | BRegProblemCode::RequestTimeout,
            ..
        } => DataLifecycleError::Transport,
        BaseRegistryClientError::Problem { .. } => {
            DataLifecycleError::Data(DataError::OperationRefused)
        }
        _ => DataLifecycleError::Data(DataError::OperationRefused),
    }
}

fn map_run_recovery_client_error(error: BaseRegistryClientError) -> DataLifecycleError {
    match error {
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::ResourceNotFound,
            ..
        } => DataLifecycleError::IngestionRunNotFound,
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::IngestionProfileMismatch,
            ..
        } => DataLifecycleError::IngestionRunProfileMismatch,
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::IngestionRunNotOpen,
            ..
        } => DataLifecycleError::IngestionRunNotOpen,
        error => map_ingestion_client_error(error),
    }
}

pub(crate) fn data_runtime() -> Result<tokio::runtime::Runtime, DataLifecycleError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| DataLifecycleError::Runtime)
}

pub(crate) fn run_export(
    posture: registry_platform_config::DeclaredPosture,
    request: DataExportRequest<'_>,
) -> Result<DataExportOutcome, DataLifecycleError> {
    let inspected = inspect_data_package(request.package)?;
    if request.max_pages == Some(0) {
        return Err(DataLifecycleError::Data(DataError::InvalidBinding));
    }
    let plan = DataExportPlan::from_compiled(
        inspected.registry(),
        request.entity,
        request.profile,
        request.fields.iter().cloned(),
    )
    .map_err(DataLifecycleError::Data)?;
    let breg_url = parse_breg_url(request.breg_url)?;
    let token = read_access_token(request.access_token_file)?;
    let mut started = load_or_start_export(&plan, &inspected, request.output, request.checkpoint)?;
    let client = build_data_http_client()?;
    let peer_policy = crate::peer_policy(posture);
    run_export_pages(
        &plan,
        &inspected,
        &mut started,
        request.max_pages,
        |data_request| dispatch_http(&client, &breg_url, &token, data_request, peer_policy),
    )?;
    Ok(DataExportOutcome {
        package_revision: inspected.package_revision,
        schema_fingerprint: inspected.schema_fingerprint,
        entity_id: plan.entity_id().to_owned(),
        profile_id: plan.profile_id().to_owned(),
        requested_fields: plan.requested_fields().to_vec(),
        completed_page_count: started.checkpoint.completed_page_count(),
        record_count: started.checkpoint.record_count(),
        output_length: started.checkpoint.output_length(),
        complete: started.checkpoint.is_complete(),
    })
}

/// Advance an export until it completes, exhausts its page budget, or the
/// server reports nothing further.
///
/// Every page append and every checkpoint publication acts through the
/// destinations the run resolved, so an ancestor replaced while the run is in
/// flight cannot redirect either write or land the two in different trees.
fn run_export_pages<Dispatch, DispatchFuture>(
    plan: &DataExportPlan,
    inspected: &InspectedDataPackage,
    started: &mut StartedExport,
    max_pages: Option<u64>,
    mut dispatch: Dispatch,
) -> Result<(), DataLifecycleError>
where
    Dispatch: FnMut(DataHttpRequest) -> DispatchFuture,
    DispatchFuture: Future<Output = Result<DataHttpResponse, DataLifecycleError>>,
{
    let runtime = data_runtime()?;
    let mut pages = 0u64;
    let max_pages = max_pages.unwrap_or(u64::MAX);
    while !started.checkpoint.is_complete() && pages < max_pages {
        let progress = runtime
            .block_on(execute_export_page_with_dispatch_error(
                plan,
                &mut started.checkpoint,
                &inspected.package_revision,
                &inspected.schema_fingerprint,
                &started.output_state,
                &started.resume_state,
                &mut dispatch,
            ))
            .map_err(|error| match error {
                ExportPageError::Dispatch(error) => error,
                ExportPageError::Data(error) => DataLifecycleError::Data(error),
            })?;
        let Some(progress) = progress else {
            break;
        };
        let (page_bytes, next_output_state, next_resume_state) = progress.into_parts();
        pages = pages.checked_add(1).ok_or(DataLifecycleError::Checkpoint)?;
        append_export_page(&started.destinations.output, &page_bytes)?;
        write_atomic_entry(
            &started.destinations.checkpoint,
            &started
                .checkpoint
                .canonical_json()
                .map_err(DataLifecycleError::Data)?,
        )?;
        started.output_state = next_output_state;
        started.resume_state = next_resume_state;
    }
    Ok(())
}

async fn dispatch_http(
    client: &Client,
    base: &ServiceBaseUrl,
    token: &str,
    request: DataHttpRequest,
    peer_policy: PeerPolicy,
) -> Result<DataHttpResponse, DataLifecycleError> {
    let url =
        data_endpoint(base, request.path_and_query()).map_err(|_| DataLifecycleError::Transport)?;
    let method = match request.method() {
        DataHttpMethod::Get => Method::GET,
        DataHttpMethod::Post => Method::POST,
    };
    let mut builder = client
        .request(method, url)
        .header(AUTHORIZATION, format!("Bearer {token}"));
    if let Some(content_type) = request.content_type() {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    if let Some(idempotency_key) = request.idempotency_key() {
        builder = builder.header("idempotency-key", idempotency_key);
    }
    let response = builder
        .body(request.body().to_vec())
        .send()
        .await
        .map_err(|_| DataLifecycleError::Transport)?;
    let status = response.status().as_u16();
    validate_response_headers(response.headers(), peer_policy).map_err(|error| match error {
        registry_platform_httputil::ResponseHeaderError::DevelopmentPeer => {
            DataLifecycleError::DevelopmentPeer
        }
        _ => DataLifecycleError::Transport,
    })?;
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = read_data_http_body(response)
        .await
        .map_err(|_| DataLifecycleError::Transport)?;
    DataHttpResponse::new(status, content_type, body).map_err(|_| DataLifecycleError::Transport)
}

fn build_data_http_client() -> Result<Client, DataLifecycleError> {
    build_data_http_client_with_timeouts(DEFAULT_REQUEST_TIMEOUT, DEFAULT_CONNECT_TIMEOUT)
}

fn build_data_http_client_with_timeouts(
    request_timeout: Duration,
    connect_timeout: Duration,
) -> Result<Client, DataLifecycleError> {
    build_client(OutboundOptions {
        request_timeout,
        connect_timeout,
        user_agent: Some(DATA_HTTP_USER_AGENT),
        trusted_root_certificates: None,
    })
    .map_err(|_| DataLifecycleError::Transport)
}

async fn read_data_http_body(
    response: reqwest::Response,
) -> Result<Vec<u8>, registry_platform_httputil::BoundedReadError> {
    read_bounded(response, MAX_DATA_HTTP_RESPONSE_BYTES as u64).await
}

pub(crate) struct InspectedDataPackage {
    package_revision: String,
    schema_fingerprint: String,
    registry: registry_breg::CompiledRegistry,
}

impl InspectedDataPackage {
    pub(crate) fn registry(&self) -> &registry_breg::CompiledRegistry {
        &self.registry
    }

    pub(crate) fn package_revision(&self) -> &str {
        &self.package_revision
    }
}

pub(crate) fn inspect_data_package(
    package: &Path,
) -> Result<InspectedDataPackage, DataLifecycleError> {
    if !package.is_absolute() {
        return Err(DataLifecycleError::PackagePath);
    }
    let inspected = inspect_package_integrity(package).map_err(DataLifecycleError::Package)?;
    Ok(InspectedDataPackage {
        package_revision: inspected.package_digest().to_owned(),
        schema_fingerprint: inspected.schema_fingerprint().to_owned(),
        registry: inspected.registry().clone(),
    })
}

/// The two files one import run reads and writes, each resolved to a held
/// parent directory descriptor when the run validates them.
///
/// Every existence check, every read, and every checkpoint publication of the
/// run acts through these, so an ancestor replaced while the run is in flight
/// can neither redirect a write nor leave the checkpoint and the state file
/// that binds it in different trees.
struct ImportDestinations {
    checkpoint: SafeEntry,
    state: SafeEntry,
    /// The checkpoint path as the operator gave it, for diagnostics.
    checkpoint_file: String,
    /// The state file path beside it, for diagnostics.
    state_file: String,
}

impl ImportDestinations {
    fn resolve(checkpoint: &Path) -> Result<Self, DataLifecycleError> {
        let state = import_state_path(checkpoint);
        Ok(ImportDestinations {
            checkpoint: resolve_write_destination(checkpoint)
                .map_err(|_| DataLifecycleError::Checkpoint)?,
            state: resolve_write_destination(&state).map_err(|_| DataLifecycleError::Checkpoint)?,
            checkpoint_file: checkpoint.display().to_string(),
            state_file: state.display().to_string(),
        })
    }
}

/// Replace the checkpoint an import run advances, through the destination the
/// run resolved at its start.
fn publish_import_checkpoint(
    destination: &SafeEntry,
    checkpoint: &DataImportCheckpoint,
) -> Result<(), DataLifecycleError> {
    write_atomic_entry(
        destination,
        &checkpoint
            .canonical_json()
            .map_err(DataLifecycleError::Data)?,
    )
}

/// The two files one export run writes, each resolved to a held parent
/// directory descriptor when the run validates them.
///
/// Every page append and every checkpoint publication of the run acts through
/// these, so an ancestor replaced while the run is in flight can neither
/// redirect a write nor leave the output and the checkpoint in different trees.
struct ExportDestinations {
    output: SafeEntry,
    checkpoint: SafeEntry,
    /// The checkpoint path as the operator gave it, for diagnostics.
    checkpoint_file: String,
}

impl ExportDestinations {
    fn resolve(output: &Path, checkpoint: &Path) -> Result<Self, DataLifecycleError> {
        Ok(ExportDestinations {
            output: resolve_write_destination(output)?,
            checkpoint: resolve_write_destination(checkpoint)?,
            checkpoint_file: checkpoint.display().to_string(),
        })
    }
}

/// One export run once its files are validated: the destinations every write of
/// the run acts through, the checkpoint it advances, and the position the next
/// page continues from.
struct StartedExport {
    destinations: ExportDestinations,
    checkpoint: DataExportCheckpoint,
    output_state: DataExportOutputState,
    resume_state: DataExportResumeState,
}

fn load_or_start_export(
    plan: &DataExportPlan,
    inspected: &InspectedDataPackage,
    output_path: &Path,
    checkpoint_path: &Path,
) -> Result<StartedExport, DataLifecycleError> {
    let destinations = ExportDestinations::resolve(output_path, checkpoint_path)?;
    let output_exists = destinations
        .output
        .exists()
        .map_err(|_| DataLifecycleError::Checkpoint)?;
    let checkpoint_exists = destinations
        .checkpoint
        .exists()
        .map_err(|_| DataLifecycleError::Checkpoint)?;
    match (output_exists, checkpoint_exists) {
        (false, false) => {
            let (checkpoint, resume_state) = DataExportCheckpoint::start(
                plan,
                &inspected.package_revision,
                &inspected.schema_fingerprint,
            )
            .map_err(DataLifecycleError::Data)?;
            let checkpoint_bytes = checkpoint
                .canonical_json()
                .map_err(DataLifecycleError::Data)?;
            reserve_export_paths(&destinations, &checkpoint_bytes)?;
            Ok(StartedExport {
                destinations,
                checkpoint,
                output_state: DataExportOutputState::empty(),
                resume_state,
            })
        }
        (true, true) => resume_existing_export(plan, inspected, destinations),
        (true, false) => Err(DataLifecycleError::ExportPair(
            ExportPairState::CheckpointMissing,
        )),
        (false, true) => Err(DataLifecycleError::ExportPair(
            ExportPairState::OutputMissing,
        )),
    }
}

fn import_state_for_checkpoint(
    plan: &DataImportPlan,
    inspected: &InspectedDataPackage,
    checkpoint: &DataImportCheckpoint,
    run_id: &str,
) -> ImportState {
    ImportState {
        api_version: IMPORT_STATE_API_VERSION.to_owned(),
        kind: IMPORT_STATE_KIND.to_owned(),
        package_revision: inspected.package_revision.clone(),
        schema_fingerprint: inspected.schema_fingerprint.clone(),
        entity_id: plan.entity_id().to_owned(),
        operation: plan.operation(),
        profile_id: plan.profile_id().to_owned(),
        input_digest: plan.input_digest().to_owned(),
        import_id: checkpoint.import_id().to_owned(),
        run_id: run_id.to_owned(),
    }
}

fn canonical_import_state(state: &ImportState) -> Result<Vec<u8>, DataLifecycleError> {
    canonicalize_json(&serde_json::to_value(state).map_err(|_| DataLifecycleError::Checkpoint)?)
        .map_err(|_| DataLifecycleError::Checkpoint)
}

fn start_checkpoint_from_state(
    plan: &DataImportPlan,
    state: &ImportState,
) -> Result<DataImportCheckpoint, DataLifecycleError> {
    DataImportCheckpoint::start_with_import_id(
        plan,
        &state.package_revision,
        &state.schema_fingerprint,
        &state.import_id,
    )
    .map_err(DataLifecycleError::Data)
}

/// Read the import state file through the shared reader, naming it `file` in
/// diagnostics, and refuse a state bound to another import.
fn read_import_state(
    entry: &SafeEntry,
    file: &str,
    plan: &DataImportPlan,
) -> Result<ImportState, DataLifecycleError> {
    let bytes = read_bounded_entry(entry, MAX_CHECKPOINT_BYTES)
        .map_err(|_| DataLifecycleError::Checkpoint)?;
    let state = Reader::new(file)
        .decode::<ImportState>(&bytes, &Expect::one(&IMPORT_STATE_FORMAT))
        .map_err(DataLifecycleError::ImportStateDocument)?
        .value;
    if state.entity_id != plan.entity_id()
        || state.operation != plan.operation()
        || state.profile_id != plan.profile_id()
        || state.input_digest != plan.input_digest()
    {
        return Err(DataLifecycleError::Checkpoint);
    }
    Ok(state)
}

/// Check an import state document `bregctl check --file` read. The state has
/// no rule beyond its shape; whether it belongs to an import is decided when
/// `bregctl data import` resumes from it.
pub(crate) fn check_import_state(document: &Document) -> Result<Vec<Diagnostic>, Report> {
    document.decode::<ImportState>()?;
    Ok(Vec::new())
}

fn import_state_api_version() -> String {
    IMPORT_STATE_API_VERSION.to_owned()
}

fn import_state_kind() -> String {
    IMPORT_STATE_KIND.to_owned()
}

fn import_state_path(checkpoint_path: &Path) -> PathBuf {
    let mut state = checkpoint_path.as_os_str().to_owned();
    state.push(".state");
    PathBuf::from(state)
}

fn read_ingestion_access_reason(
    path: Option<&Path>,
) -> Result<Option<BRegAccessReason>, DataLifecycleError> {
    path.map(|path| {
        if !path.is_absolute() {
            return Err(DataLifecycleError::AccessReason);
        }
        let bytes = read_bounded_regular(path, BRegAccessReason::MAX_BYTES as u64)
            .map_err(|_| DataLifecycleError::AccessReason)?;
        let reason = std::str::from_utf8(&bytes).map_err(|_| DataLifecycleError::AccessReason)?;
        BRegAccessReason::new(reason).map_err(|_| DataLifecycleError::AccessReason)
    })
    .transpose()
}

pub(crate) fn read_access_token(path: &Path) -> Result<String, DataLifecycleError> {
    if !path.is_absolute() {
        return Err(DataLifecycleError::Token);
    }
    let bytes =
        read_bounded_regular(path, MAX_TOKEN_BYTES).map_err(|_| DataLifecycleError::Token)?;
    parse_access_token(&bytes)
}

/// Read the access token as [`read_access_token`] does, from a file this
/// user owns, that no other user can read, and that has a single link: the
/// file is a bearer credential. The checks apply to the file opened, and the
/// token is read from that same file.
pub(crate) fn read_owner_only_access_token(path: &Path) -> Result<String, DataLifecycleError> {
    use std::os::unix::fs::MetadataExt as _;

    if !path.is_absolute() {
        return Err(DataLifecycleError::Token);
    }
    let entry = SafeEntry::resolve(path).map_err(|_| DataLifecycleError::Token)?;
    let file = entry.open_read().map_err(|_| DataLifecycleError::Token)?;
    let metadata = file.metadata().map_err(|_| DataLifecycleError::Token)?;
    if !metadata.is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() == 0
        || metadata.len() > MAX_TOKEN_BYTES
    {
        return Err(DataLifecycleError::Token);
    }
    let mut bytes = Vec::new();
    file.take(MAX_TOKEN_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| DataLifecycleError::Token)?;
    if bytes.len() as u64 > MAX_TOKEN_BYTES {
        return Err(DataLifecycleError::Token);
    }
    parse_access_token(&bytes)
}

fn parse_access_token(bytes: &[u8]) -> Result<String, DataLifecycleError> {
    let token = std::str::from_utf8(bytes).map_err(|_| DataLifecycleError::Token)?;
    let token = token.trim_end_matches(['\r', '\n']);
    if token.is_empty()
        || token.len() > MAX_TOKEN_BYTES as usize
        || token.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
    {
        return Err(DataLifecycleError::Token);
    }
    Ok(token.to_owned())
}

pub(crate) fn parse_breg_url(value: &str) -> Result<ServiceBaseUrl, DataLifecycleError> {
    let url = Url::parse(value).map_err(|_| DataLifecycleError::BRegUrl)?;
    ServiceBaseUrl::new(url).map_err(|_| DataLifecycleError::BRegUrl)
}

fn data_endpoint(base: &ServiceBaseUrl, path_and_query: &str) -> Result<Url, ()> {
    let (path, query) = path_and_query
        .split_once('?')
        .map_or((path_and_query, None), |(path, query)| (path, Some(query)));
    let path = path.strip_prefix('/').ok_or(())?;
    let mut url = base.join(path).map_err(|_| ())?;
    url.set_query(query);
    Ok(url)
}

fn read_bounded_regular(path: &Path, max_bytes: u64) -> Result<Vec<u8>, io::Error> {
    read_bounded_entry(
        &SafeEntry::resolve(path).map_err(SafePathError::into_io)?,
        max_bytes,
    )
}

/// Read a bounded regular file through a held entry, so the bytes come from the
/// file that entry resolved.
fn read_bounded_entry(entry: &SafeEntry, max_bytes: u64) -> Result<Vec<u8>, io::Error> {
    let file = entry.open_read()?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > max_bytes {
        return Err(io::Error::other("invalid file"));
    }
    let read_limit = max_bytes
        .checked_add(1)
        .ok_or_else(|| io::Error::other("invalid file limit"))?;
    let mut bytes = Vec::with_capacity(
        usize::try_from(metadata.len()).map_err(|_| io::Error::other("invalid file"))?,
    );
    file.take(read_limit).read_to_end(&mut bytes)?;
    if bytes.is_empty() || u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(io::Error::other("invalid file"));
    }
    Ok(bytes)
}

fn reserve_export_paths(
    destinations: &ExportDestinations,
    checkpoint_bytes: &[u8],
) -> Result<(), DataLifecycleError> {
    write_atomic_create_new_entry(&destinations.output, &[])?;
    write_atomic_create_new_entry(&destinations.checkpoint, checkpoint_bytes)
}

/// Restore an export from its output file and the checkpoint that records the
/// committed prefix of that file.
///
/// The export appends one page and then publishes the checkpoint recording it,
/// so a killed process or a refused checkpoint publication leaves an output
/// file one page longer than the checkpoint accounts for. Recovery streams
/// exactly the checkpointed prefix, requires the checkpoint to describe those
/// bytes, and only then discards the tail past them through the descriptor the
/// prefix was read from. An output shorter than the checkpoint, a prefix the
/// checkpoint does not describe, a checkpoint bound to another export, a tail
/// longer than one page, and any tail following a checkpoint that already
/// reports the export complete are refused, and refusal leaves both files as
/// they are.
fn resume_existing_export(
    plan: &DataExportPlan,
    inspected: &InspectedDataPackage,
    destinations: ExportDestinations,
) -> Result<StartedExport, DataLifecycleError> {
    let checkpoint_bytes = read_bounded_entry(&destinations.checkpoint, MAX_CHECKPOINT_BYTES)
        .map_err(|_| DataLifecycleError::Checkpoint)?;
    // The recorded output length only bounds the prefix that is streamed; the
    // checkpoint is still matched against the bytes that prefix hashes to.
    let checkpoint = DataExportCheckpoint::read(&destinations.checkpoint_file, &checkpoint_bytes)
        .map_err(DataLifecycleError::Data)?;
    let committed_length = checkpoint.output_length();
    // One descriptor serves the prefix read and the tail discard, so the file
    // whose prefix matched the checkpoint is the file that gets shortened.
    let file = destinations
        .output
        .open_read_write()
        .map_err(|_| DataLifecycleError::Output)?;
    let metadata = file.metadata().map_err(|_| DataLifecycleError::Output)?;
    if !metadata.is_file() {
        return Err(DataLifecycleError::Output);
    }
    let tail_length = metadata
        .len()
        .checked_sub(committed_length)
        .ok_or(DataLifecycleError::Data(DataError::CheckpointMismatch))?;
    if tail_length > MAX_UNCOMMITTED_EXPORT_TAIL_BYTES {
        return Err(DataLifecycleError::Data(DataError::CheckpointMismatch));
    }
    let output_state = read_export_output_prefix(&file, committed_length)?;
    let (checkpoint, resume_state) = checkpoint
        .resume(
            plan,
            &inspected.package_revision,
            &inspected.schema_fingerprint,
            &output_state,
        )
        .map_err(DataLifecycleError::Data)?;
    if tail_length > 0 {
        // A checkpoint reporting the export complete is published after the
        // last page, so no interrupted append can follow it.
        if checkpoint.is_complete() {
            return Err(DataLifecycleError::Data(DataError::CheckpointMismatch));
        }
        file.set_len(committed_length)
            .and_then(|()| file.sync_all())
            .map_err(|_| DataLifecycleError::Output)?;
    }
    Ok(StartedExport {
        destinations,
        checkpoint,
        output_state,
        resume_state,
    })
}

/// Stream exactly the checkpointed prefix of an open output file into the
/// incremental state the checkpoint is matched against. A prefix that ends
/// inside a record is refused, since it is not canonical JSON Lines.
fn read_export_output_prefix(
    file: &File,
    length: u64,
) -> Result<DataExportOutputState, DataLifecycleError> {
    DataExportOutputState::from_reader(file.take(length)).map_err(DataLifecycleError::Data)
}

fn append_export_page(destination: &SafeEntry, page: &[u8]) -> Result<(), DataLifecycleError> {
    check_write_destination(destination, true)?;
    let mut file = destination
        .open_append()
        .map_err(|_| DataLifecycleError::Output)?;
    if !file
        .metadata()
        .map_err(|_| DataLifecycleError::Output)?
        .is_file()
    {
        return Err(DataLifecycleError::Output);
    }
    file.write_all(page)
        .and_then(|()| file.sync_all())
        .map_err(|_| DataLifecycleError::Output)
}

/// Replace a destination's bytes through its held parent descriptor: stage a
/// sibling temporary, then rename it over the destination.
fn write_atomic_entry(destination: &SafeEntry, bytes: &[u8]) -> Result<(), DataLifecycleError> {
    check_write_destination(destination, true)?;
    let temporary = write_atomic_temporary(destination.parent(), bytes)?;
    destination.replace_from(&temporary).map_err(|_| {
        let _ = destination.parent().remove_file(&temporary);
        DataLifecycleError::Output
    })?;
    sync_publication_parent(destination.parent())
}

/// Create a destination through its held parent descriptor, refusing to replace
/// an entry that already exists.
fn write_atomic_create_new_entry(
    destination: &SafeEntry,
    bytes: &[u8],
) -> Result<(), DataLifecycleError> {
    check_write_destination(destination, false)?;
    let temporary = write_atomic_temporary(destination.parent(), bytes)?;
    // A hard link never replaces an existing destination, so a losing writer
    // keeps the winner's bytes.
    destination
        .publish_new_from(&temporary)
        .map_err(|_| DataLifecycleError::Output)?;
    sync_publication_parent(destination.parent())
}

/// Resolve an output path to its held parent directory descriptor. Every later
/// staging, append, link, rename, and cleanup runs through the returned
/// descriptor, so replacing an ancestor afterwards cannot redirect the write.
pub(crate) fn resolve_write_destination(path: &Path) -> Result<SafeEntry, DataLifecycleError> {
    if path.as_os_str().is_empty() || super::has_parent_component(path) {
        return Err(DataLifecycleError::Output);
    }
    SafeEntry::resolve(path).map_err(|_| DataLifecycleError::Output)
}

/// Refuse a destination that is neither absent nor an existing regular file.
/// The entry is read through the held parent descriptor, so the check covers
/// the entry the write acts on rather than whatever the pathname reaches.
fn check_write_destination(
    destination: &SafeEntry,
    allow_existing_regular_file: bool,
) -> Result<(), DataLifecycleError> {
    match destination.stat() {
        Ok(stat) if stat.is_symlink() || !stat.is_file() => Err(DataLifecycleError::Output),
        Ok(_) if !allow_existing_regular_file => Err(DataLifecycleError::Output),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(DataLifecycleError::Output),
    }
}

fn write_atomic_temporary(parent: &SafeDir, bytes: &[u8]) -> Result<OsString, DataLifecycleError> {
    let (temporary, mut file) = create_write_temporary(parent)?;
    if file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .is_err()
    {
        drop(file);
        let _ = parent.remove_file(&temporary);
        return Err(DataLifecycleError::Output);
    }
    drop(file);
    Ok(temporary)
}

/// Create an owner-only staging file beside a destination, through the held
/// parent descriptor. The name is fresh: an existing entry of that name, a
/// symbolic link included, is skipped rather than opened.
pub(crate) fn create_write_temporary(
    parent: &SafeDir,
) -> Result<(OsString, File), DataLifecycleError> {
    for _ in 0..MAX_ATOMIC_WRITE_TEMP_ATTEMPTS {
        let temporary =
            atomic_write_temporary_name(DATA_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed));
        match parent.create_new(&temporary, 0o600) {
            Ok(file) => return Ok((temporary, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(DataLifecycleError::Output),
        }
    }
    Err(DataLifecycleError::Output)
}

/// Report a published entry only once the directory that names it is durable.
/// A rename or link that survives in the page cache alone can be lost by a
/// crash, which would leave an output whose checkpoint reverted to an earlier
/// page and a tail no resume could account for.
pub(crate) fn sync_publication_parent(parent: &SafeDir) -> Result<(), DataLifecycleError> {
    if publication_sync_faulted() {
        return Err(DataLifecycleError::Output);
    }
    parent.sync().map_err(|_| DataLifecycleError::Output)
}

// Test-only seam that stands in for a directory the filesystem could not make
// durable. It fires where a published entry would be reported as written,
// which is the window a lost rename opens.
#[cfg(test)]
thread_local! {
    static PUBLICATION_SYNC_FAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn publication_sync_faulted() -> bool {
    PUBLICATION_SYNC_FAULT.with(std::cell::Cell::get)
}

#[cfg(not(test))]
fn publication_sync_faulted() -> bool {
    false
}

/// Make every publication in this thread fail its parent directory sync until
/// the returned guard drops.
#[cfg(test)]
fn install_publication_sync_fault() -> PublicationSyncFaultGuard {
    PUBLICATION_SYNC_FAULT.with(|faulted| faulted.set(true));
    PublicationSyncFaultGuard
}

/// Clears the fault, so one test cannot leak it into the next test on the same
/// thread.
#[cfg(test)]
struct PublicationSyncFaultGuard;

#[cfg(test)]
impl Drop for PublicationSyncFaultGuard {
    fn drop(&mut self) {
        PUBLICATION_SYNC_FAULT.with(|faulted| faulted.set(false));
    }
}

fn atomic_write_temporary_name(sequence: u64) -> OsString {
    OsString::from(format!(
        ".bregctl-data-{}-{sequence}.tmp",
        std::process::id()
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::process::Command;
    use std::sync::{
        atomic::{AtomicUsize, Ordering as AtomicOrdering},
        Arc,
    };
    use std::thread;
    use std::time::{Duration as StdDuration, Instant};

    use registry_breg::compiler::{compile_project, CompileProfile};
    use registry_breg::contract::parse_project_json;
    use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
    use serde_json::{json, Value};

    use super::*;
    use registry_breg::data::execute_export_page;

    #[test]
    fn an_owner_only_access_token_file_is_read_and_a_shared_one_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let scratch = tempfile::tempdir().unwrap();
        let token = scratch.path().join("token");
        fs::write(&token, b"synthetic-token\n").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_owner_only_access_token(&token).unwrap(),
            "synthetic-token"
        );
        for mode in [0o640, 0o604, 0o644] {
            fs::set_permissions(&token, fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(
                    read_owner_only_access_token(&token),
                    Err(DataLifecycleError::Token)
                ),
                "mode {mode:o}"
            );
        }
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
        let second_link = scratch.path().join("token-link");
        fs::hard_link(&token, &second_link).unwrap();
        assert!(matches!(
            read_owner_only_access_token(&token),
            Err(DataLifecycleError::Token)
        ));
        assert!(matches!(
            read_owner_only_access_token(Path::new("token")),
            Err(DataLifecycleError::Token)
        ));
    }

    #[test]
    fn a_development_peer_ingestion_answer_keeps_its_refusal_kind() {
        assert!(matches!(
            map_ingestion_client_error(BaseRegistryClientError::DevelopmentPeer),
            DataLifecycleError::DevelopmentPeer
        ));
    }

    #[test]
    fn a_chunk_policy_refusal_says_that_the_import_needs_a_proposal() {
        assert!(matches!(
            map_ingestion_client_error(BaseRegistryClientError::Problem {
                status: 409,
                code: BRegProblemCode::MutationProposalRequired,
                trace_id: registry_platform_httpsec::TraceId::parse(INGESTION_TRACE_ID).unwrap(),
                field_path: None,
                rule: None,
                constraint: None,
                field_rule_constraint: None,
                refusal_code: None,
            }),
            DataLifecycleError::ImportProposalRequired
        ));
    }

    const ENTITY: &str = "record";
    const PROFILE: &str = "operator";
    const PACKAGE: &str = "package-revision";
    const SCHEMA: &str = "schema-fingerprint";
    /// The run id every scripted run document names. It is a fixed v4-shaped
    /// value, so the sidecar and the wire fixtures agree on one run.
    const RUN_ID: &str = "00000000-0000-4000-8000-000000000001";
    /// A canonical trace context every scripted response carries: 32 and 16
    /// nonzero lowercase hex digits, version 01.
    const INGESTION_TRACE_ID: &str = "0123456789abcdef0123456789abcdef";
    const INGESTION_SPAN_ID: &str = "0123456789abcdef";

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn read_http_request(stream: &mut TcpStream) -> Vec<u8> {
        stream
            .set_read_timeout(Some(StdDuration::from_secs(2)))
            .unwrap();
        let mut request = Vec::new();
        let mut header_end = None;
        let mut buffer = [0_u8; 1024];
        while header_end.is_none() {
            let read = stream.read(&mut buffer).unwrap();
            if read == 0 {
                return request;
            }
            request.extend_from_slice(&buffer[..read]);
            header_end = request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|index| index + 4);
        }
        let header_end = header_end.unwrap();
        let headers = String::from_utf8_lossy(&request[..header_end]);
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while request.len() < header_end.saturating_add(content_length) {
            let read = stream.read(&mut buffer).unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        request
    }

    fn spawn_one_response_server(response: Vec<u8>) -> (SocketAddr, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_http_request(&mut stream);
            stream.write_all(&response).unwrap();
            stream.flush().unwrap();
            request
        });
        (address, handle)
    }

    fn test_directory(label: &str) -> PathBuf {
        let directory = std::env::current_dir().unwrap().join(format!(
            ".bregctl-data-test-{}-{}-{}",
            std::process::id(),
            label,
            DATA_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        directory
    }

    fn compiled() -> registry_breg::CompiledRegistry {
        compiled_with(&["create", "batch", "list"])
    }

    fn compiled_with(operations: &[&str]) -> registry_breg::CompiledRegistry {
        let project = parse_project_json(&data_project_source(operations)).unwrap();
        compile_project(&project, &[], CompileProfile::Authoring).unwrap()
    }

    fn data_project_source(operations: &[&str]) -> Vec<u8> {
        let source = json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "ctl-data", "version": "1", "defaultLanguage": "en",
                         "canonicalBaseIri": "https://ctl-data.example.test"},
            "package": {"sourceRevision": "data-package-regression"},
            "datasets": {"test-dataset": {}},
            "recordTypes": {ENTITY: {
                "primaryDataset": "test-dataset",
                "route": "records",
                "mutationMode": "create-only",
                "batch": {"maximumItems": 2, "maximumBytes": 400},
                "fields": [
                    {"id": "code", "type": "string", "minimumLength": 2, "maximumLength": 16,
                     "required": true, "classification": "internal"}
                ]
            }},
            "accessProfiles": {PROFILE: {
                "principalClaim": "principal",
                "requiredScopes": ["records:write"],
                "permissions": {"records": [{
                    "recordType": ENTITY,
                    "operations": operations,
                    "readableFields": ["code"],
                    "writableFields": ["code"],
                    "allowDataExport": true,
                  "rowBoundaries": "unrestricted"
                }]}
            }}
        });
        serde_json::to_vec(&source).unwrap()
    }

    fn large_manifest_package_source() -> Vec<u8> {
        let review_codes = (0..250)
            .map(|index| format!("review-capacity-code-{index:03}"))
            .collect::<Vec<_>>();
        let record_types = (0..3)
            .map(|target| {
                let mut fields = vec![json!({
                    "id": "label", "type": "string", "required": true,
                    "maximumLength": 80, "classification": "internal"
                })];
                fields.extend((0..80).map(|field| {
                    json!({
                        "id": format!("code-{field:02}"), "type": "vocabulary-code",
                        "vocabulary": "review-code", "required": false,
                        "classification": "internal"
                    })
                }));
                (
                    format!("case-{target}"),
                    json!({
                        "primaryDataset": "cases",
                        "route": format!("cases-{target}"),
                        "mutationMode": "mutable",
                        "mutationPolicy": {"patch": "proposal-required"},
                        "batch": {"maximumItems": 2, "maximumBytes": 400},
                        "fields": fields
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let targets = (0..3)
            .map(|target| {
                json!({
                    "recordType": format!("case-{target}"),
                    "rowBoundaries": "unrestricted"
                })
            })
            .collect::<Vec<_>>();
        let readable_inputs = (0..3)
            .flat_map(|target| [format!("case-{target}"), format!("case-{target}-label")])
            .collect::<Vec<_>>();
        let actions = (0..4)
            .map(|flow| {
                let inputs = (0..3)
                    .flat_map(|target| {
                        [
                            json!({
                                "id": format!("case-{target}"), "type": "reference",
                                "target": format!("case-{target}"), "required": true,
                                "classification": "internal"
                            }),
                            json!({
                                "id": format!("case-{target}-label"), "type": "string",
                                "required": true, "maximumLength": 80,
                                "classification": "internal"
                            }),
                        ]
                    })
                    .collect::<Vec<_>>();
                let effects = (0..3)
                    .map(|target| {
                        json!({
                            "id": format!("update-{target}"),
                            "target": {"fromInput": format!("case-{target}")},
                            "operation": "patch",
                            "set": {"label": {"fromInput": format!("case-{target}-label")}}
                        })
                    })
                    .collect::<Vec<_>>();
                (
                    format!("review-flow-{flow}"),
                    json!({
                        "execution": {"mode": "proposal", "proposal": {
                            "review": {"type": "none"},
                            "application": {"mode": "manual"},
                            "retention": {"mode": "retain"}
                        }},
                        "inputs": inputs,
                        "plan": {"type": "fixed", "effects": effects}
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let access_profiles = (0..4)
            .map(|profile| {
                let action_permissions = (0..4)
                    .map(|flow| {
                        json!({
                            "action": format!("review-flow-{flow}"),
                            "operations": ["start"],
                            "targets": targets
                        })
                    })
                    .collect::<Vec<_>>();
                let proposal_permissions = (0..4)
                    .map(|flow| {
                        json!({
                            "action": format!("review-flow-{flow}"),
                            "operations": ["get", "list", "edit", "submit", "cancel", "apply"],
                            "party": "owner",
                            "readableInputs": readable_inputs,
                            "targets": targets
                        })
                    })
                    .collect::<Vec<_>>();
                let mut permissions = json!({
                    "actions": action_permissions,
                    "proposals": proposal_permissions
                });
                if profile == 0 {
                    permissions["records"] = json!([{
                        "recordType": "case-0",
                        "operations": ["create", "batch", "get", "list"],
                        "readableFields": ["label"],
                        "writableFields": ["label"],
                        "allowDataExport": true,
                        "rowBoundaries": "unrestricted"
                    }]);
                }
                (
                    format!("reviewer-{profile}"),
                    json!({
                        "default": profile == 0,
                        "principalClaim": "principal",
                        "requiredScopes": [format!("review:{profile}")],
                        "permissions": permissions
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        serde_json::to_vec(&json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {
                "id": "review-capacity", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://review-capacity.example.test"
            },
            "package": {"sourceRevision": "data-package-regression"},
            "manifestProjection": {
                "accessProfile": "reviewer-0",
                "classificationCeiling": "internal",
                "catalog": {
                    "baseUrl": "https://review-capacity.example.test",
                    "title": "Review Capacity Registry",
                    "publisher": {"id": "review-authority", "name": "Review Authority"}
                },
                "authorities": [{"id": "review-authority", "name": "Review Authority"}],
                "publicServices": [{"id": "review-service", "title": "Review Service", "competentAuthority": "review-authority"}],
                "datasets": [{
                    "id": "cases", "title": "Cases",
                    "owner": "Review Authority", "status": "active"
                }],
                "dataServices": [{
                    "id": "review-api", "title": "Review API",
                    "endpointUrl": "https://review-capacity.example.test",
                    "servesDatasets": ["cases"]
                }],
                "distributions": []
            },
            "datasets": {"cases": {}},
            "vocabularies": {"review-code": {"values": review_codes}},
            "recordTypes": record_types,
            "actions": actions,
            "accessProfiles": access_profiles
        }))
        .expect("large-manifest package source serializes")
    }

    fn publish_data_package_fixture(path: &Path, source: Vec<u8>) {
        use registry_breg::package::{
            prepare_package, PackageBuildRequest, PackageMigrationPlanInput, PackageSourceFile,
        };

        let prepared = prepare_package(PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: "data-package-regression".to_owned(),
            schema_fingerprint: format!("sha256:{}", "0".repeat(64)),
            project: PackageSourceFile {
                path: "source/registry.json".to_owned(),
                bytes: source,
            },
            modules: Vec::new(),
            fixture_journeys: PackageSourceFile {
                path: "tests/journeys.yaml".to_owned(),
                bytes: b"apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys\njourneys: []\n".to_vec(),
            },
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        }).expect("the data fixture package prepares");
        prepared
            .publish_to_directory(path)
            .expect("the data fixture package publishes");
    }

    #[test]
    fn ingestion_and_statistics_commands_apply_the_declared_peer_policy() {
        let scratch = tempfile::tempdir().unwrap();
        let package = scratch.path().join("package");
        let input = scratch.path().join("input.jsonl");
        let token = scratch.path().join("token");
        let checkpoint = scratch.path().join("checkpoint.json");
        publish_data_package_fixture(&package, large_manifest_package_source());
        fs::write(
            &input,
            b"{\"operation\":\"create\",\"data\":{\"label\":\"AA\"}}\n",
        )
        .unwrap();
        fs::write(&token, b"synthetic-token").unwrap();
        let import = [
            "data",
            "import",
            "--package",
            package.to_str().unwrap(),
            "--record-type",
            "case-0",
            "--profile",
            "reviewer-0",
            "--operation",
            "create",
            "--input",
            input.to_str().unwrap(),
            "--checkpoint",
            checkpoint.to_str().unwrap(),
        ];
        let list = [
            "data",
            "runs",
            "list",
            "--record-route",
            "cases-0",
            "--profile",
            "reviewer-0",
        ];
        let cancel = [
            "data",
            "runs",
            "cancel",
            "--record-route",
            "cases-0",
            "--profile",
            "reviewer-0",
            "--run-id",
            RUN_ID,
        ];
        let publish = [
            "statistics",
            "publish",
            "--dataset",
            "dataset",
            "--period",
            "2026",
            "--status",
            "final",
            "--profile",
            "operator",
            "--idempotency-key",
            "publish-fixture",
        ];
        let withdraw = [
            "statistics",
            "withdraw",
            "--dataset",
            "dataset",
            "--period",
            "2026",
            "--version",
            "1",
            "--reason",
            "computation-error",
            "--profile",
            "operator",
            "--idempotency-key",
            "withdraw-fixture",
        ];
        for (command, prefix, response_failure) in [
            (
                import.as_slice(),
                "data.import",
                "data.import.response.refused",
            ),
            (
                list.as_slice(),
                "data.runs.list",
                "data.runs.list.response.refused",
            ),
            (
                cancel.as_slice(),
                "data.runs.cancel",
                "data.runs.cancel.response.refused",
            ),
            (
                publish.as_slice(),
                "statistics",
                "statistics.response.invalid",
            ),
            (
                withdraw.as_slice(),
                "statistics",
                "statistics.response.invalid",
            ),
        ] {
            for posture in ["production", "development"] {
                // A malformed body distinguishes passing the peer gate from
                // refusing the mark, independently of successful DTO decoding.
                let marked_response = String::from_utf8(ingestion_http_response(200, "OK", b"{}"))
                    .unwrap()
                    .replacen("\r\n", "\r\nRegistry-Posture: development\r\n", 1);
                let (address, server) = spawn_one_response_server(marked_response.into_bytes());
                let url = format!("http://{address}");
                let mut arguments = vec!["bregctl", "--format", "json"];
                arguments.extend_from_slice(command);
                arguments.extend([
                    "--posture",
                    posture,
                    "--breg-url",
                    &url,
                    "--access-token-file",
                    token.to_str().unwrap(),
                ]);
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                let status = crate::run_from(arguments, &mut stdout, &mut stderr);
                assert_eq!(
                    status,
                    std::process::ExitCode::from(1),
                    "{prefix} {posture}"
                );
                let report: Value = serde_json::from_slice(&stdout).unwrap();
                let expected = if posture == "production" {
                    format!("{prefix}.development-peer")
                } else {
                    response_failure.to_owned()
                };
                assert_eq!(report["diagnostics"][0]["code"], expected, "{report}");
                assert!(!server.join().unwrap().is_empty());
            }
        }
    }

    #[test]
    fn data_validate_accepts_a_verified_manifest_above_the_checkpoint_bound() {
        let directory = tempfile::tempdir().expect("large package test directory is created");
        let package = directory.path().join("package");
        let input = directory.path().join("input.jsonl");
        let source = large_manifest_package_source();
        let project = parse_project_json(&source).expect("large package project parses");
        let compiled = compile_project(&project, &[], CompileProfile::Production)
            .expect("large package project compiles in production");
        assert!(
            compiled.ddl().statements.len() <= registry_breg::package::MAX_MIGRATION_STATEMENTS,
            "the regression package remains inside the supported migration capacity"
        );
        publish_data_package_fixture(&package, source);
        assert!(
            fs::metadata(package.join("package.json")).unwrap().len() > MAX_CHECKPOINT_BYTES,
            "the regression package must cross the stale data-workflow read bound"
        );
        inspect_package_integrity(&package)
            .expect("the package verifier accepts the large manifest");
        fs::write(
            &input,
            b"{\"operation\":\"create\",\"data\":{\"label\":\"AA\"}}\n",
        )
        .unwrap();

        let outcome = validate_import(DataValidateRequest {
            package: &package,
            entity: "case-0",
            operation: DataImportOperation::Create,
            profile: "reviewer-0",
            input: &input,
        })
        .expect("data validation accepts every package the package verifier accepts");
        assert_eq!(outcome.entity_id, "case-0");
        assert_eq!(outcome.item_count, 1);
    }

    fn import_plan_and_inspected(input: &[u8]) -> (DataImportPlan, InspectedDataPackage) {
        plan_and_inspected(compiled(), input)
    }

    /// A plan through an `import` grant, which drives the same run routes.
    fn import_grant_plan_and_inspected(input: &[u8]) -> (DataImportPlan, InspectedDataPackage) {
        plan_and_inspected(compiled_with(&["import", "list"]), input)
    }

    fn plan_and_inspected(
        registry: registry_breg::CompiledRegistry,
        input: &[u8],
    ) -> (DataImportPlan, InspectedDataPackage) {
        let plan = DataImportPlan::from_jsonl(
            &registry,
            ENTITY,
            DataImportOperation::Create,
            PROFILE,
            input,
        )
        .unwrap();
        let inspected = InspectedDataPackage {
            package_revision: PACKAGE.to_owned(),
            schema_fingerprint: SCHEMA.to_owned(),
            registry,
        };
        (plan, inspected)
    }

    fn export_plan_and_inspected() -> (DataExportPlan, InspectedDataPackage) {
        let registry = compiled();
        let plan = DataExportPlan::from_compiled(&registry, ENTITY, PROFILE, ["code"]).unwrap();
        let inspected = InspectedDataPackage {
            package_revision: PACKAGE.to_owned(),
            schema_fingerprint: SCHEMA.to_owned(),
            registry,
        };
        (plan, inspected)
    }

    fn export_page_bytes(code: &str, next_cursor: Option<&str>) -> Vec<u8> {
        canonicalize_json(&json!({
            "items": [{
                "recordId": "00000000-0000-4000-8000-000000000001",
                "revisionId": "1",
                "domainData": {"code": code}
            }],
            "pageInfo": {"nextCursor": next_cursor},
            "meta": {
                "registryId": "ctl-data",
                "datasetId": "test-dataset",
                "recordTypeId": ENTITY
            }
        }))
        .unwrap()
    }

    fn export_response(code: &str, next_cursor: Option<&str>) -> DataHttpResponse {
        DataHttpResponse::new(
            200,
            Some("application/json".to_owned()),
            export_page_bytes(code, next_cursor),
        )
        .unwrap()
    }

    /// One scripted exchange for the multi-response server: the bytes to
    /// answer with, or a connection dropped once the request is read.
    enum ScriptedExchange {
        Respond(Vec<u8>),
        Drop,
    }

    /// Serve one scripted response per connection, in order, then close. Every
    /// response names `Connection: close`, so the maintained client opens one
    /// connection per exchange and the script lines up with the protocol
    /// sequence. The thread returns every request it read, and any request
    /// beyond the script fails the test.
    fn spawn_scripted_server(
        script: Vec<ScriptedExchange>,
    ) -> (SocketAddr, thread::JoinHandle<Vec<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut requests = Vec::new();
            let deadline = Instant::now() + StdDuration::from_secs(60);
            for exchange in script {
                let mut stream = loop {
                    if Instant::now() > deadline {
                        return requests;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(StdDuration::from_millis(5));
                        }
                        Err(error) => panic!("scripted server failed: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                requests.push(read_http_request(&mut stream));
                if let ScriptedExchange::Respond(response) = exchange {
                    stream.write_all(&response).unwrap();
                    stream.flush().unwrap();
                }
                // A dropped exchange closes without answering.
            }
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + StdDuration::from_millis(300);
            loop {
                if Instant::now() > deadline {
                    return requests;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = read_http_request(&mut stream);
                        panic!("scripted server received a request beyond its script");
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(StdDuration::from_millis(5));
                    }
                    Err(error) => panic!("scripted server failed: {error}"),
                }
            }
        });
        (address, handle)
    }

    /// The import input the scripted runs carry: three items, which the
    /// compiled batch bound of two items splits into two chunks.
    fn import_input() -> Vec<u8> {
        br#"{"operation":"create","data":{"code":"AA"}}
{"operation":"create","data":{"code":"BB"}}
{"operation":"create","data":{"code":"CC"}}
"#
        .to_vec()
    }

    /// One ingestion response: the exact media type, cache policy, and trace
    /// context the maintained client requires, plus `Connection: close` so one
    /// connection carries exactly one exchange.
    fn ingestion_http_response(status: u16, reason: &str, body: &[u8]) -> Vec<u8> {
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n\
             Cache-Control: no-store\r\nVary: authorization, accept\r\n\
             traceparent: 00-{INGESTION_TRACE_ID}-{INGESTION_SPAN_ID}-01\r\n\
             Connection: close\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut response = head.into_bytes();
        response.extend_from_slice(body);
        response
    }

    /// One run document, with the committed boundary the plan implies at
    /// `next_chunk_index` derived from the plan's own chunks.
    fn ingestion_run_value(
        plan: &DataImportPlan,
        input: &[u8],
        next_chunk_index: u64,
        status: &str,
    ) -> Value {
        let (committed_items, committed_prefix_digest) = if next_chunk_index == 0 {
            (0_u64, ingestion_prefix_digest(&[]))
        } else {
            let chunk = &plan.chunks()[(next_chunk_index - 1) as usize];
            (
                chunk.item_range().end,
                ingestion_prefix_digest(&input[..chunk.next_byte_offset() as usize]),
            )
        };
        json!({
            "runId": RUN_ID,
            "status": status,
            "blockedReason": if status == "blocked" {
                json!("activePackageChanged")
            } else {
                Value::Null
            },
            "recordType": ENTITY,
            "operation": "create",
            "profileId": PROFILE,
            "packageRevision": PACKAGE,
            "schemaFingerprint": SCHEMA,
            "inputDigest": plan.input_digest(),
            "inputLength": plan.input_length(),
            "itemCount": plan.item_count(),
            "chunkCount": plan.chunks().len(),
            "chunkAlgorithmVersion": BREG_INGESTION_CHUNK_ALGORITHM_VERSION,
            "maximumItems": u64::from(plan.maximum_items()),
            "maximumBytes": u64::from(plan.maximum_bytes()),
            "nextChunkIndex": next_chunk_index,
            "committedItems": committed_items,
            "committedPrefixDigest": committed_prefix_digest,
            "lastAttempt": Value::Null,
            "createdAt": "2026-09-19T00:00:00Z",
            "updatedAt": "2026-09-19T00:01:00Z",
            "complete": status == "complete",
        })
    }

    /// One retained create receipt, naming the chunk and digest the server committed.
    fn ingestion_receipt_value(
        chunk: &registry_breg::data::DataChunk,
        replayed: bool,
        snapshot: &str,
    ) -> Value {
        let batch = parse_json_strict(chunk.canonical_body()).unwrap();
        let items = batch["items"].as_array().unwrap();
        let results = chunk
            .item_range()
            .zip(items)
            .map(|(position, item)| {
                assert_eq!(item["operation"], "create");
                json!({
                    "operation": "create",
                    "etag": "\"breg-record-v1-abcdef012345\"",
                    "record": {
                        "recordId": format!("00000000-0000-4000-8000-{:012x}", position + 1),
                        "revisionId": "1",
                        "domainData": item["data"]
                    }
                })
            })
            .collect::<Vec<_>>();
        json!({
            "chunkIndex": chunk.index(),
            "digest": chunk.digest(),
            "replayed": replayed,
            "erased": false,
            "batch": {"snapshot": snapshot, "results": results}
        })
    }

    /// The `{run}` body a run creation or read answers with.
    fn ingestion_run_response(
        status: u16,
        reason: &str,
        plan: &DataImportPlan,
        input: &[u8],
        next_chunk_index: u64,
        run_status: &str,
    ) -> Vec<u8> {
        let body = canonicalize_json(&json!({
            "run": ingestion_run_value(plan, input, next_chunk_index, run_status)
        }))
        .unwrap();
        ingestion_http_response(status, reason, &body)
    }

    /// The `{run, receipt}` body a chunk submission answers with. The receipt
    /// names the chunk the drive encodes, and the run reports the boundary
    /// after that chunk committed.
    fn ingestion_submission_response(
        plan: &DataImportPlan,
        input: &[u8],
        chunk_index: u64,
        replayed: bool,
        run_status: &str,
    ) -> Vec<u8> {
        let chunk = &plan.chunks()[usize::try_from(chunk_index).unwrap()];
        let body = canonicalize_json(&json!({
            "run": ingestion_run_value(plan, input, chunk_index + 1, run_status),
            "receipt": ingestion_receipt_value(chunk, replayed, "breg1_00000000-0000-4000-8000-000000000002"),
        }))
        .unwrap();
        ingestion_http_response(200, "OK", &body)
    }

    /// One run document blocked for the named wire reason.
    fn blocked_run_response(plan: &DataImportPlan, input: &[u8], reason: &str) -> Vec<u8> {
        let mut run = ingestion_run_value(plan, input, 0, "blocked");
        run["blockedReason"] = json!(reason);
        let body = canonicalize_json(&json!({ "run": run })).unwrap();
        ingestion_http_response(200, "OK", &body)
    }

    /// One problem answer carrying the published type, title, and detail the
    /// maintained client checks for `code`.
    fn problem_response(code: BRegProblemCode, reason: &str) -> Vec<u8> {
        let body = serde_json::to_vec(&json!({
            "type": format!(
                "https://id.registrystack.org/problems/registry-breg/{}",
                code.code().replace('.', "/")
            ),
            "title": reason,
            "status": code.status(),
            "detail": code.detail(),
            "code": code.code(),
            "traceId": INGESTION_TRACE_ID
        }))
        .unwrap();
        let head = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: application/problem+json\r\n\
             Cache-Control: no-store\r\nVary: authorization, accept\r\n\
             traceparent: 00-{INGESTION_TRACE_ID}-{INGESTION_SPAN_ID}-01\r\n\
             Connection: close\r\nContent-Length: {}\r\n\r\n",
            code.status(),
            body.len()
        );
        let mut response = head.into_bytes();
        response.extend_from_slice(&body);
        response
    }

    /// Stage the sidecar pair a rerun resumes from: the v2 state naming the
    /// run, and optionally the checkpoint at the boundary the local file
    /// happens to hold.
    fn staged_import(
        plan: &DataImportPlan,
        inspected: &InspectedDataPackage,
        checkpoint_path: &Path,
        checkpoint_chunks: Option<u64>,
    ) -> ImportState {
        let state_path = import_state_path(checkpoint_path);
        let checkpoint = DataImportCheckpoint::start(plan, PACKAGE, SCHEMA).unwrap();
        let state = import_state_for_checkpoint(plan, inspected, &checkpoint, RUN_ID);
        fs::write(&state_path, canonical_import_state(&state).unwrap()).unwrap();
        if let Some(committed) = checkpoint_chunks {
            let mut advanced = checkpoint;
            for chunk_index in 0..committed {
                advanced
                    .commit_chunk(plan, PACKAGE, SCHEMA, chunk_index, &state.import_id)
                    .unwrap();
            }
            fs::write(checkpoint_path, advanced.canonical_json().unwrap()).unwrap();
        }
        state
    }

    /// One drive against the scripted server: the plan, the package binding,
    /// the source input, and the maintained client pointed at the server.
    fn ingestion_drive<'a>(
        plan: &'a DataImportPlan,
        inspected: &'a InspectedDataPackage,
        input: &'a [u8],
        client: &'a BaseRegistryClient,
    ) -> IngestionDrive<'a> {
        IngestionDrive {
            plan,
            inspected,
            input,
            client,
            entity_route: ingestion_entity_route(inspected, plan).unwrap(),
            access_reason: None,
            runtime: data_runtime().unwrap(),
        }
    }

    /// The request line, headers, and parsed body of one captured request. A
    /// bodyless request parses as `null`.
    fn request_parts(request: &[u8]) -> (String, Vec<(String, String)>, Value) {
        let text = String::from_utf8_lossy(request).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        let request_line = lines.next().unwrap().to_owned();
        let headers = lines
            .filter_map(|line| {
                line.split_once(':')
                    .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
            })
            .collect();
        let body = if body.is_empty() {
            Value::Null
        } else {
            parse_json_strict(body.as_bytes()).unwrap()
        };
        (request_line, headers, body)
    }

    /// The value of one captured request header, by name.
    fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
        headers
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, value)| value.as_str())
            .unwrap()
    }

    #[test]
    fn run_recovery_uses_the_supplied_api_route_profile_and_creator_token() {
        let input = import_input();
        let (plan, _) = import_plan_and_inspected(&input);
        let list_body = canonicalize_json(&json!({
            "runs": [ingestion_run_value(&plan, &input, 0, "blocked")],
            "hasMore": false,
            "nextCursor": Value::Null,
        }))
        .unwrap();
        let (address, handle) = spawn_scripted_server(vec![
            ScriptedExchange::Respond(problem_response(
                BRegProblemCode::RequestAccessReasonRequired,
                "Bad Request",
            )),
            ScriptedExchange::Respond(ingestion_http_response(200, "OK", &list_body)),
            ScriptedExchange::Respond(ingestion_run_response(
                200,
                "OK",
                &plan,
                &input,
                0,
                "cancelled",
            )),
        ]);
        let directory = test_directory("run-recovery");
        let token_file = directory.join("access-token");
        fs::write(&token_file, b"TEST-TOKEN\n").unwrap();
        let reason_file = directory.join("reason");
        fs::write(&reason_file, b"Review").unwrap();
        let base = format!("http://{address}");

        let mut list_arguments = vec![
            OsString::from("bregctl"),
            OsString::from("--format"),
            OsString::from("json"),
            OsString::from("data"),
            OsString::from("runs"),
            OsString::from("list"),
            OsString::from("--breg-url"),
            OsString::from(&base),
            OsString::from("--access-token-file"),
            token_file.as_os_str().to_owned(),
            OsString::from("--record-route"),
            OsString::from("records"),
            OsString::from("--profile"),
            OsString::from(PROFILE),
            OsString::from("--status"),
            OsString::from("blocked"),
            OsString::from("--input-digest"),
            OsString::from(plan.input_digest()),
            OsString::from("--cursor"),
            OsString::from(RUN_ID),
            OsString::from("--limit"),
            OsString::from("25"),
        ];
        let mut refusal_stdout = Vec::new();
        let mut refusal_stderr = Vec::new();
        assert_eq!(
            crate::run_from(
                list_arguments.clone(),
                &mut refusal_stdout,
                &mut refusal_stderr
            ),
            std::process::ExitCode::FAILURE
        );
        let refusal = parse_json_strict(&refusal_stdout).unwrap();
        assert_eq!(
            refusal["diagnostics"][0]["code"],
            "data.runs.list.access-reason.required"
        );
        assert_eq!(refusal["diagnostics"][0]["path"], "accessReasonFile");
        list_arguments.extend([
            OsString::from("--access-reason-file"),
            reason_file.as_os_str().to_owned(),
        ]);
        let mut list_stdout = Vec::new();
        let mut list_stderr = Vec::new();
        assert_eq!(
            crate::run_from(list_arguments, &mut list_stdout, &mut list_stderr),
            std::process::ExitCode::SUCCESS
        );
        assert!(list_stderr.is_empty());
        let listed = parse_json_strict(&list_stdout).unwrap();
        assert_eq!(listed["ok"], true);
        assert_eq!(listed["command"], "data runs list");
        assert_eq!(listed["recordRoute"], "records");
        assert_eq!(listed["profileId"], PROFILE);
        assert_eq!(listed["runs"].as_array().unwrap().len(), 1);
        assert_eq!(listed["runs"][0]["status"], "blocked");

        let mut cancel_stdout = Vec::new();
        let mut cancel_stderr = Vec::new();
        assert_eq!(
            crate::run_from(
                vec![
                    OsString::from("bregctl"),
                    OsString::from("--format"),
                    OsString::from("json"),
                    OsString::from("data"),
                    OsString::from("runs"),
                    OsString::from("cancel"),
                    OsString::from("--breg-url"),
                    OsString::from(&base),
                    OsString::from("--access-token-file"),
                    token_file.as_os_str().to_owned(),
                    OsString::from("--access-reason-file"),
                    reason_file.as_os_str().to_owned(),
                    OsString::from("--record-route"),
                    OsString::from("records"),
                    OsString::from("--profile"),
                    OsString::from(PROFILE),
                    OsString::from("--run-id"),
                    OsString::from(RUN_ID),
                ],
                &mut cancel_stdout,
                &mut cancel_stderr,
            ),
            std::process::ExitCode::SUCCESS
        );
        assert!(cancel_stderr.is_empty());
        let cancelled = parse_json_strict(&cancel_stdout).unwrap();
        assert_eq!(cancelled["ok"], true);
        assert_eq!(cancelled["command"], "data runs cancel");
        assert_eq!(cancelled["recordRoute"], "records");
        assert_eq!(cancelled["profileId"], PROFILE);
        assert_eq!(cancelled["run"]["status"], "cancelled");

        let requests = handle.join().unwrap();
        assert_eq!(requests.len(), 3);
        let (refused_line, refused_headers, refused_body) = request_parts(&requests[0]);
        assert!(refused_headers
            .iter()
            .all(|(name, _)| name != "registry-access-reason"));
        assert_eq!(refused_body, Value::Null);
        let (list_line, list_headers, list_body) = request_parts(&requests[1]);
        assert_eq!(refused_line, list_line);
        assert_eq!(
            list_line,
            format!(
                "GET /v1/records/records/ingestion-runs?accessProfile=operator&limit=25&cursor={RUN_ID}&status=blocked&inputDigest={} HTTP/1.1",
                plan.input_digest()
            )
        );
        assert_eq!(
            header_value(&list_headers, "authorization"),
            "Bearer TEST-TOKEN"
        );
        assert_eq!(
            header_value(&list_headers, "registry-access-reason"),
            "UmV2aWV3"
        );
        assert!(!String::from_utf8_lossy(&list_stdout).contains("UmV2aWV3"));
        assert_eq!(list_body, Value::Null);

        let (cancel_line, cancel_headers, cancel_body) = request_parts(&requests[2]);
        assert_eq!(
            cancel_line,
            format!(
                "POST /v1/records/records/ingestion-runs/{RUN_ID}/cancel?accessProfile=operator HTTP/1.1"
            )
        );
        assert_eq!(
            header_value(&cancel_headers, "authorization"),
            "Bearer TEST-TOKEN"
        );
        assert!(cancel_headers
            .iter()
            .all(|(name, _)| name != "content-type"));
        assert_eq!(
            header_value(&cancel_headers, "registry-access-reason"),
            "UmV2aWV3"
        );
        assert!(!String::from_utf8_lossy(&cancel_stdout).contains("UmV2aWV3"));
        assert_eq!(cancel_body, Value::Null);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn import_resume_sends_a_fresh_reason_and_preserves_the_sidecars() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let directory = tempfile::tempdir().unwrap();
        let package = directory.path().join("package");
        let input_path = directory.path().join("input.jsonl");
        let token_path = directory.path().join("access-token");
        let reason_path = directory.path().join("reason");
        let checkpoint_path = directory.path().join("checkpoint.json");
        let input = import_input();
        publish_data_package_fixture(&package, data_project_source(&["create", "batch", "list"]));
        fs::write(&input_path, &input).unwrap();
        fs::write(&token_path, b"TEST-TOKEN").unwrap();
        let inspected = inspect_data_package(&package).unwrap();
        let plan = DataImportPlan::from_jsonl(
            inspected.registry(),
            ENTITY,
            DataImportOperation::Create,
            PROFILE,
            &input,
        )
        .unwrap();

        let run = |index, status| {
            let mut value = ingestion_run_value(&plan, &input, index, status);
            value["packageRevision"] = json!(inspected.package_revision);
            value["schemaFingerprint"] = json!(inspected.schema_fingerprint);
            value
        };
        let answer = |code, text, body| {
            ScriptedExchange::Respond(ingestion_http_response(
                code,
                text,
                &canonicalize_json(&body).unwrap(),
            ))
        };
        let submission = |index: u64, status| {
            let chunk = &plan.chunks()[usize::try_from(index).unwrap()];
            answer(
                200,
                "OK",
                json!({
                    "run": run(index + 1, status),
                    "receipt": ingestion_receipt_value(chunk, false, "breg1_00000000-0000-4000-8000-000000000004")
                }),
            )
        };
        let (address, server) = spawn_scripted_server(vec![
            answer(201, "Created", json!({"run": run(0, "open")})),
            submission(0, "open"),
            answer(200, "OK", json!({"run": run(1, "open")})),
            ScriptedExchange::Drop,
            answer(200, "OK", json!({"run": run(1, "open")})),
            submission(1, "complete"),
        ]);
        let url = format!("http://{address}");
        let invoke = |reason: &str, max_chunks: Option<&str>, code| {
            fs::write(&reason_path, reason).unwrap();
            let mut args = vec![
                "bregctl",
                "--format",
                "json",
                "data",
                "import",
                "--package",
                package.to_str().unwrap(),
                "--breg-url",
                &url,
                "--access-token-file",
                token_path.to_str().unwrap(),
                "--access-reason-file",
                reason_path.to_str().unwrap(),
                "--record-type",
                ENTITY,
                "--profile",
                PROFILE,
                "--operation",
                "create",
                "--input",
                input_path.to_str().unwrap(),
                "--checkpoint",
                checkpoint_path.to_str().unwrap(),
            ];
            if let Some(max_chunks) = max_chunks {
                args.extend(["--max-chunks", max_chunks]);
            }
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            assert_eq!(crate::run_from(args, &mut stdout, &mut stderr), code);
            for output in [&stdout, &stderr] {
                let output = String::from_utf8_lossy(output);
                assert!(!output.contains(reason));
                assert!(!output.contains(&URL_SAFE_NO_PAD.encode(reason)));
                assert!(!output.contains("synthetic-canary"));
            }
            parse_json_strict(&stdout).unwrap()
        };
        let invalid = invoke(
            "synthetic-canary\ninvalid",
            None,
            std::process::ExitCode::FAILURE,
        );
        assert_eq!(
            invalid["diagnostics"][0]["code"],
            "data.import.access-reason.refused"
        );
        assert!(!checkpoint_path.exists());
        assert!(!import_state_path(&checkpoint_path).exists());

        let first = " Initial synthetic-canary é ";
        let continued = " Resume synthetic-canary λ ";
        let first_result = invoke(first, Some("1"), std::process::ExitCode::SUCCESS);
        let state_bytes = fs::read(import_state_path(&checkpoint_path)).unwrap();
        let state_document = parse_json_strict(&state_bytes).unwrap();
        // Only the random import ID comes from the actual files. Reconstruct
        // every other member and both complete canonical sidecars.
        let import_id = state_document["importId"].as_str().unwrap();
        let mut checkpoint = DataImportCheckpoint::start_with_import_id(
            &plan,
            &inspected.package_revision,
            &inspected.schema_fingerprint,
            import_id,
        )
        .unwrap();
        let state = import_state_for_checkpoint(&plan, &inspected, &checkpoint, RUN_ID);
        let mut assert_checkpoint = |index, result: Value| {
            assert_eq!(result["runId"], RUN_ID);
            assert_eq!(result["complete"], index == 1);
            checkpoint
                .commit_chunk(
                    &plan,
                    &inspected.package_revision,
                    &inspected.schema_fingerprint,
                    index as u64,
                    &state.import_id,
                )
                .unwrap();
            assert_eq!(
                fs::read(&checkpoint_path).unwrap(),
                checkpoint.canonical_json().unwrap()
            );
            assert_eq!(
                fs::read(import_state_path(&checkpoint_path)).unwrap(),
                canonical_import_state(&state).unwrap()
            );
        };
        assert_checkpoint(0, first_result);
        assert_checkpoint(1, invoke(continued, None, std::process::ExitCode::SUCCESS));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 6);
        for (index, request) in requests.iter().enumerate() {
            let (line, headers, body) = request_parts(request);
            let reason = if index < 2 { first } else { continued };
            let encoded = URL_SAFE_NO_PAD.encode(reason);
            assert_eq!(
                headers
                    .iter()
                    .filter(|(name, _)| name == "registry-access-reason")
                    .count(),
                1
            );
            assert_eq!(header_value(&headers, "registry-access-reason"), encoded);
            assert!(!line.contains(&encoded));
            assert!(!body.to_string().contains(&encoded));
            assert!(!body.to_string().contains("synthetic-canary"));
        }
        assert_eq!(requests[3], requests[5]);
    }

    #[test]
    fn an_import_announces_the_run_and_submits_chunks_through_the_run_routes() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);
        assert_eq!(plan.chunks().len(), 2);
        let directory = test_directory("ingestion-shape");
        let checkpoint_path = directory.join("import.checkpoint.json");
        let (address, handle) = spawn_scripted_server(vec![
            ScriptedExchange::Respond(ingestion_run_response(
                201, "Created", &plan, &input, 0, "open",
            )),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 0, false, "open",
            )),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 1, false, "complete",
            )),
        ]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);

        let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
        let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
        let outcome = submit_ingestion_chunks(&drive, &mut started, None).unwrap();
        let requests = handle.join().unwrap();

        assert_eq!(requests.len(), 3);
        assert!(started.checkpoint.is_complete());
        assert!(outcome.complete);
        assert_eq!(outcome.run_id, RUN_ID);
        assert_eq!(outcome.completed_chunk_count, 2);
        assert_eq!(outcome.committed_items, 3);
        assert_eq!(
            fs::read(&checkpoint_path).unwrap(),
            started.checkpoint.canonical_json().unwrap()
        );
        assert!(import_state_path(&checkpoint_path).exists());

        // The announcement carries every binding the plan and the package
        // derived, and no value from the source rows.
        let (request_line, headers, announcement) = request_parts(&requests[0]);
        assert_eq!(
            request_line,
            "POST /v1/records/records/ingestion-runs?accessProfile=operator HTTP/1.1"
        );
        assert_eq!(
            announcement,
            json!({
                "operation": "create",
                "profileId": PROFILE,
                "packageRevision": PACKAGE,
                "schemaFingerprint": SCHEMA,
                "inputDigest": plan.input_digest(),
                "inputLength": plan.input_length(),
                "itemCount": plan.item_count(),
                "chunkCount": plan.chunks().len(),
                "chunkAlgorithmVersion": BREG_INGESTION_CHUNK_ALGORITHM_VERSION,
            })
        );
        assert_eq!(header_value(&headers, "authorization"), "Bearer TEST-TOKEN");
        assert_eq!(header_value(&headers, "accept"), "application/json");
        assert_eq!(header_value(&headers, "content-type"), "application/json");
        assert_eq!(header_value(&headers, "user-agent"), DATA_HTTP_USER_AGENT);
        assert!(headers
            .iter()
            .all(|(name, _)| name != "idempotency-key" && name != "registry-access-reason"));

        // Every chunk names its index, its digest, and the digest of the
        // source prefix it ends at, all derived from the plan's chunking of
        // the same input.
        for (chunk_index, request) in requests[1..].iter().enumerate() {
            let (request_line, _, submission) = request_parts(request);
            assert_eq!(
                request_line,
                format!(
                    "POST /v1/records/records/ingestion-runs/{RUN_ID}/chunks\
                     ?accessProfile=operator HTTP/1.1"
                )
            );
            let chunk = &plan.chunks()[chunk_index];
            let expected_items =
                parse_json_strict(chunk.canonical_body()).unwrap()["items"].clone();
            assert_eq!(
                submission,
                json!({
                    "chunkIndex": chunk_index,
                    "items": expected_items,
                    "digest": chunk.digest(),
                    "prefixDigest": ingestion_prefix_digest(
                        &input[..chunk.next_byte_offset() as usize]
                    ),
                })
            );
        }

        fs::remove_dir_all(directory).unwrap();
    }

    /// The registry whose batch byte bound is the protocol's highest, with one
    /// text field large enough to fill it, so a plan can place a chunk's
    /// canonical batch body exactly at the batch byte ceiling.
    fn ceiling_compiled() -> registry_breg::CompiledRegistry {
        let source = json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "ctl-data", "version": "1", "defaultLanguage": "en",
                         "canonicalBaseIri": "https://ctl-data.example.test"},
            "datasets": {"test-dataset": {}},
            "recordTypes": {ENTITY: {
                "primaryDataset": "test-dataset",
                "route": "records",
                "mutationMode": "create-only",
                "batch": {
                    "maximumItems": 2,
                    "maximumBytes": registry_breg::compiler::MAX_BATCH_BYTES
                },
                "fields": [
                    {"id": "payload", "type": "text", "maximumLength": 3_000_000,
                     "required": true, "classification": "internal"}
                ]
            }},
            "accessProfiles": {PROFILE: {
                "principalClaim": "principal",
                "requiredScopes": ["records:write"],
                "permissions": {"records": [{
                    "recordType": ENTITY,
                    "operations": ["create", "batch", "list"],
                    "readableFields": ["payload"],
                    "writableFields": ["payload"],
                    "allowDataExport": true,
                    "rowBoundaries": "unrestricted"
                }]}
            }}
        });
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        compile_project(&project, &[], CompileProfile::Authoring).unwrap()
    }

    /// One padded item: each padding character adds one encoded byte to every
    /// body the item appears in, and nothing else moves.
    fn ceiling_item(padding: usize) -> Value {
        json!({
            "operation": "create",
            "data": {"payload": "x".repeat(padding)}
        })
    }

    /// The canonical batch body of one padded item.
    fn ceiling_items_body(padding: usize) -> Vec<u8> {
        canonicalize_json(&json!({ "items": [ceiling_item(padding)] })).unwrap()
    }

    #[test]
    fn a_chunk_at_the_batch_byte_ceiling_encodes_within_the_envelope_headroom() {
        // The client ceiling mirrors the engine's chunk request ceiling: the
        // batch byte ceiling plus the chunk envelope's own members. If the two
        // drift apart, a chunk one side admits is refused by the other.
        assert_eq!(
            registry_breg_client::MAXIMUM_BREG_INGESTION_CHUNK_BODY_BYTES,
            usize::try_from(registry_breg::compiler::INGESTION_CHUNK_REQUEST_CEILING).unwrap()
        );
        let ceiling = usize::try_from(registry_breg::compiler::MAX_BATCH_BYTES).unwrap();

        // One item whose canonical batch body is exactly the batch byte
        // ceiling: the largest chunk the planner may lawfully produce.
        let padding = ceiling - ceiling_items_body(0).len();
        assert_eq!(ceiling_items_body(padding).len(), ceiling);
        let mut input = canonicalize_json(&ceiling_item(padding)).unwrap();
        input.push(b'\n');

        // The planner and the validator accept a chunk at the ceiling.
        let registry = ceiling_compiled();
        let plan = DataImportPlan::from_jsonl(
            &registry,
            ENTITY,
            DataImportOperation::Create,
            PROFILE,
            &input,
        )
        .unwrap();
        assert_eq!(plan.maximum_bytes() as usize, ceiling);
        assert_eq!(plan.chunks().len(), 1);
        assert_eq!(plan.chunks()[0].canonical_body().len(), ceiling);

        // The envelope the importer submits carries that body plus its own
        // members, so it passes the plain mutation ceiling while staying
        // within the chunk request ceiling: exactly the headroom both sides
        // reserve.
        let encoded = encode_ingestion_chunk(&plan, &input, 0).unwrap();
        assert!(
            encoded.body_len() > registry_breg_client::MAXIMUM_BREG_MUTATION_BODY_BYTES,
            "the ceiling-sized chunk must actually exercise the envelope headroom"
        );
        assert!(
            encoded.body_len() <= registry_breg_client::MAXIMUM_BREG_INGESTION_CHUNK_BODY_BYTES
        );

        // One envelope byte beyond the ceiling is still refused, so the
        // allowance is bounded, not open-ended.
        let probe = BRegIngestionChunk::new(0, vec![ceiling_item(0)], ingestion_prefix_digest(&[]))
            .unwrap();
        let overhead = probe.body_len() - ceiling_items_body(0).len();
        let beyond = registry_breg_client::MAXIMUM_BREG_INGESTION_CHUNK_BODY_BYTES + 1
            - overhead
            - ceiling_items_body(0).len();
        let refused =
            BRegIngestionChunk::new(0, vec![ceiling_item(beyond)], ingestion_prefix_digest(&[]))
                .unwrap_err();
        assert_eq!(
            refused,
            registry_breg_client::BRegIngestionError::BodyTooLarge
        );
    }

    #[test]
    fn a_rerun_resumes_the_named_run_at_the_servers_next_chunk() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);
        let directory = test_directory("ingestion-resume");
        let checkpoint_path = directory.join("import.checkpoint.json");
        staged_import(&plan, &inspected, &checkpoint_path, Some(0));
        let (address, handle) = spawn_scripted_server(vec![
            ScriptedExchange::Respond(ingestion_run_response(200, "OK", &plan, &input, 1, "open")),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 1, false, "complete",
            )),
        ]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);

        let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
        let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
        let outcome = submit_ingestion_chunks(&drive, &mut started, None).unwrap();
        let requests = handle.join().unwrap();

        // The rerun reads the run under the plan's own profile (an entity
        // with several batch-capable profiles must not fall back to the
        // route default and lose the run), takes the server's
        // nextChunkIndex, and submits only the chunk after it: chunk 0 is
        // never re-sent.
        assert_eq!(requests.len(), 2);
        assert_eq!(
            request_parts(&requests[0]).0,
            format!(
                "GET /v1/records/records/ingestion-runs/{RUN_ID}\
                 ?accessProfile=operator HTTP/1.1"
            )
        );
        let (chunk_request, _, submission) = request_parts(&requests[1]);
        assert_eq!(
            chunk_request,
            format!(
                "POST /v1/records/records/ingestion-runs/{RUN_ID}/chunks\
                 ?accessProfile=operator HTTP/1.1"
            )
        );
        assert_eq!(submission["chunkIndex"], 1);
        assert_eq!(submission["digest"], plan.chunks()[1].digest());

        assert!(outcome.complete);
        assert_eq!(outcome.completed_chunk_count, 2);
        assert_eq!(outcome.committed_items, 3);
        // The local file was behind the server and now records the boundary
        // the server maintained.
        assert_eq!(
            fs::read(&checkpoint_path).unwrap(),
            started.checkpoint.canonical_json().unwrap()
        );
        assert!(started.checkpoint.is_complete());

        fs::remove_dir_all(directory).unwrap();
    }

    /// The run outlives an activation that changes none of its rules, and by
    /// then the operator holds the later package. The state file still names
    /// the package the run was planned against, and the service decides
    /// whether the run continues.
    #[test]
    fn a_rerun_from_a_later_package_continues_the_named_run() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);
        let directory = test_directory("ingestion-later-package");
        let checkpoint_path = directory.join("import.checkpoint.json");
        staged_import(&plan, &inspected, &checkpoint_path, Some(1));
        let later = InspectedDataPackage {
            package_revision: format!("sha256:{}", "9".repeat(64)),
            schema_fingerprint: format!("sha256:{}", "8".repeat(64)),
            registry: compiled(),
        };
        for (status, continues) in [("blocked", false), ("open", true)] {
            let mut exchanges = vec![ScriptedExchange::Respond(ingestion_run_response(
                200, "OK", &plan, &input, 1, status,
            ))];
            if continues {
                exchanges.push(ScriptedExchange::Respond(ingestion_submission_response(
                    &plan, &input, 1, false, "complete",
                )));
            }
            let (address, handle) = spawn_scripted_server(exchanges);
            let base = parse_breg_url(&format!("http://{address}")).unwrap();
            let client =
                ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
            let drive = ingestion_drive(&plan, &later, &input, &client);
            let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
            let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
            let outcome = submit_ingestion_chunks(&drive, &mut started, None);
            handle.join().unwrap();
            if continues {
                let outcome = outcome.unwrap();
                assert!(outcome.complete);
                assert_eq!(outcome.package_revision, inspected.package_revision);
            } else {
                assert!(matches!(
                    outcome,
                    Err(DataLifecycleError::ImportRunBlocked(Some(
                        BRegIngestionBlockedReason::ActivePackageChanged
                    )))
                ));
            }
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_lost_chunk_answer_replays_the_exact_chunk_bytes() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);
        let directory = test_directory("ingestion-lost-answer");
        let checkpoint_path = directory.join("import.checkpoint.json");
        let (address, handle) = spawn_scripted_server(vec![
            ScriptedExchange::Respond(ingestion_run_response(
                201, "Created", &plan, &input, 0, "open",
            )),
            // The first chunk submission commits, but its answer never arrives.
            ScriptedExchange::Drop,
            ScriptedExchange::Respond(ingestion_run_response(200, "OK", &plan, &input, 0, "open")),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 0, true, "open",
            )),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 1, false, "complete",
            )),
        ]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);

        let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
        let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
        let outcome = submit_ingestion_chunks(&drive, &mut started, None).unwrap();
        let requests = handle.join().unwrap();

        assert_eq!(requests.len(), 5);
        // The replay sends byte-identical chunk bytes, not a new chunk.
        assert_eq!(requests[1], requests[3]);
        assert!(outcome.complete);
        assert_eq!(outcome.committed_items, 3);

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_service_unavailable_chunk_answer_recovers_from_the_run_state() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);
        let directory = test_directory("ingestion-unavailable-answer");
        let checkpoint_path = directory.join("import.checkpoint.json");
        // A chunk can commit and still answer 503, the same ambiguity a
        // dropped connection leaves, so the recovery path re-reads the run
        // instead of exiting on the refusal.
        let unavailable = {
            let body = serde_json::to_vec(&json!({
                "type": "https://id.registrystack.org/problems/registry-breg/service/unavailable",
                "title": "Service Unavailable",
                "status": 503,
                "detail": "The Registry mutation service is unavailable.",
                "code": "service.unavailable",
                "traceId": INGESTION_TRACE_ID
            }))
            .unwrap();
            let head = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: \
                 application/problem+json\r\nCache-Control: no-store\r\nVary: \
                 authorization, accept\r\ntraceparent: \
                 00-{INGESTION_TRACE_ID}-{INGESTION_SPAN_ID}-01\r\nConnection: \
                 close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let mut response = head.into_bytes();
            response.extend_from_slice(&body);
            response
        };
        let (address, handle) = spawn_scripted_server(vec![
            ScriptedExchange::Respond(ingestion_run_response(
                201, "Created", &plan, &input, 0, "open",
            )),
            ScriptedExchange::Respond(unavailable),
            ScriptedExchange::Respond(ingestion_run_response(200, "OK", &plan, &input, 0, "open")),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 0, true, "open",
            )),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 1, false, "complete",
            )),
        ]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);

        let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
        let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
        let outcome = submit_ingestion_chunks(&drive, &mut started, None).unwrap();
        let requests = handle.join().unwrap();

        assert_eq!(requests.len(), 5);
        // The refused answer sends the exact chunk bytes again, not a new chunk.
        assert_eq!(requests[1], requests[3]);
        assert!(outcome.complete);
        assert_eq!(outcome.committed_items, 3);

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_committed_chunk_whose_answer_was_lost_is_adopted_without_a_replay() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);
        let directory = test_directory("ingestion-committed-silently");
        let checkpoint_path = directory.join("import.checkpoint.json");
        let (address, handle) = spawn_scripted_server(vec![
            ScriptedExchange::Respond(ingestion_run_response(
                201, "Created", &plan, &input, 0, "open",
            )),
            // The chunk commits and the connection drops: the run has already
            // moved past it, so the rerun adopts the boundary instead of
            // replaying the chunk.
            ScriptedExchange::Drop,
            ScriptedExchange::Respond(ingestion_run_response(200, "OK", &plan, &input, 1, "open")),
        ]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);

        let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
        let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
        let outcome = submit_ingestion_chunks(&drive, &mut started, Some(1)).unwrap();
        let requests = handle.join().unwrap();

        // One creation, one lost submission, one run read: chunk 0 was sent
        // exactly once and chunk 1 is still due.
        assert_eq!(requests.len(), 3);
        assert!(!outcome.complete);
        assert_eq!(outcome.completed_chunk_count, 1);
        assert_eq!(outcome.committed_items, 2);
        assert_eq!(started.checkpoint.completed_chunk_count(), 1);
        assert_eq!(
            fs::read(&checkpoint_path).unwrap(),
            started.checkpoint.canonical_json().unwrap()
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn an_unknown_sidecar_version_is_refused_without_a_request_and_without_rendering_values() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);
        let directory = test_directory("ingestion-unknown-version-sidecar");
        let checkpoint_path = directory.join("import.checkpoint.json");
        let state_path = import_state_path(&checkpoint_path);
        for (kind, code) in [
            ("BRegctlDataImportState", "config.wrong-kind"),
            (IMPORT_STATE_KIND, "config.unsupported-api-version"),
        ] {
            // A version this bregctl never wrote or retired.
            let unknown = json!({
                "apiVersion": "id.registrystack.org/formats/breg/data-import-state/v99",
                "kind": kind,
                "packageRevision": PACKAGE,
                "schemaFingerprint": SCHEMA,
                "entityId": ENTITY,
                "operation": "create",
                "profileId": PROFILE,
                "inputDigest": plan.input_digest(),
                "importId": "018f06d6-0248-4c7f-8a7e-df9dfbd83d2c",
                "runId": "018f06d6-0248-4c7f-8a7e-df9dfbd83d2d",
                "unknownCredential": "SECRET-CANARY",
            });
            let unknown_bytes = canonicalize_json(&unknown).unwrap();
            fs::write(&state_path, &unknown_bytes).unwrap();
            let (address, handle) = spawn_scripted_server(Vec::new());
            let base = parse_breg_url(&format!("http://{address}")).unwrap();
            let client =
                ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
            let drive = ingestion_drive(&plan, &inspected, &input, &client);

            let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
            let error = match load_or_start_ingestion(&drive, destinations) {
                Err(error) => error,
                Ok(_) => panic!("a sidecar of an unknown version is refused rather than resumed"),
            };
            let requests = handle.join().unwrap();

            assert_state_refused_with(&error, code);
            let rendered = format!("{error:?}");
            assert!(!rendered.contains("SECRET-CANARY"), "{kind}");
            assert!(!rendered.contains(PACKAGE), "{kind}");
            // The refusal happens before any network use, and the sidecar is
            // left untouched.
            assert!(requests.is_empty(), "{kind}");
            assert_eq!(fs::read(&state_path).unwrap(), unknown_bytes, "{kind}");
            assert!(!checkpoint_path.exists(), "{kind}");
        }

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn the_registered_import_state_example_reads() {
        let example = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/examples/formats/import.checkpoint.json.state");
        let bytes = fs::read(example).expect("the import state example reads");
        let state = Reader::new("import.checkpoint.json.state")
            .decode::<ImportState>(&bytes, &Expect::one(&IMPORT_STATE_FORMAT))
            .expect("the import state example is accepted")
            .value;
        assert_eq!(canonical_import_state(&state).unwrap(), bytes);
    }

    #[test]
    fn a_state_file_an_earlier_bregctl_wrote_is_refused_by_its_retired_header() {
        let input = import_input();
        let (plan, _) = import_plan_and_inspected(&input);
        let directory = test_directory("ingestion-retired-sidecar");
        let checkpoint_path = directory.join("import.checkpoint.json");
        let state_path = import_state_path(&checkpoint_path);
        let state_file = state_path.display().to_string();
        let state_entry = resolve_write_destination(&state_path).unwrap();
        for (kind, code) in [
            ("BRegctlDataImportState", "config.wrong-kind"),
            (IMPORT_STATE_KIND, "config.retired-api-version"),
        ] {
            let earlier = json!({
                "apiVersion": "registry.registrystack.org/bregctl-data/v2",
                "kind": kind,
                "packageRevision": PACKAGE,
                "schemaFingerprint": SCHEMA,
                "entityId": ENTITY,
                "operation": "create",
                "profileId": PROFILE,
                "inputDigest": plan.input_digest(),
                "importId": "018f06d6-0248-4c7f-8a7e-df9dfbd83d2c",
                "runId": RUN_ID,
            });
            fs::write(&state_path, canonicalize_json(&earlier).unwrap()).unwrap();
            let error = read_import_state(&state_entry, &state_file, &plan)
                .expect_err("an earlier header is refused");
            assert_state_refused_with(&error, code);
        }
        let DataLifecycleError::ImportStateDocument(report) =
            read_import_state(&state_entry, &state_file, &plan).unwrap_err()
        else {
            unreachable!("the loop asserted a document refusal");
        };
        assert!(report.diagnostics()[0]
            .suggested_action
            .contains("Finish this import with the bregctl that wrote the state file"));

        fs::remove_dir_all(directory).unwrap();
    }

    /// The state file was refused by the shared reader with `code`, naming
    /// the file in every diagnostic.
    fn assert_state_refused_with(error: &DataLifecycleError, code: &str) {
        let DataLifecycleError::ImportStateDocument(report) = error else {
            panic!("expected a document refusal, got {error:?}");
        };
        assert!(
            report
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "expected {code} in {:?}",
            report.diagnostics()
        );
        for diagnostic in report.diagnostics() {
            let file = diagnostic
                .source
                .as_ref()
                .map(|source| source.file.as_str());
            assert!(
                file.is_some_and(|file| file.ends_with(".state")),
                "every diagnostic names the state file"
            );
        }
    }

    #[test]
    fn a_blocked_run_and_a_cancelled_run_stop_the_import_with_distinct_errors() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);
        let directory = test_directory("ingestion-terminal-states");
        let checkpoint_path = directory.join("import.checkpoint.json");

        for (run_status, blocked) in [("blocked", true), ("cancelled", false)] {
            staged_import(&plan, &inspected, &checkpoint_path, None);
            let (address, handle) = spawn_scripted_server(vec![ScriptedExchange::Respond(
                ingestion_run_response(200, "OK", &plan, &input, 0, run_status),
            )]);
            let base = parse_breg_url(&format!("http://{address}")).unwrap();
            let client =
                ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
            let drive = ingestion_drive(&plan, &inspected, &input, &client);

            let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
            let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
            let error = submit_ingestion_chunks(&drive, &mut started, None).unwrap_err();
            let requests = handle.join().unwrap();

            // The run is still inspectable: nothing but the read reached the
            // server, and no chunk was sent to a run that refuses it.
            assert_eq!(requests.len(), 1);
            let surfaced = if blocked {
                matches!(
                    error,
                    DataLifecycleError::ImportRunBlocked(Some(
                        BRegIngestionBlockedReason::ActivePackageChanged
                    ))
                )
            } else {
                matches!(error, DataLifecycleError::ImportRunCancelled)
            };
            assert!(surfaced, "{run_status} surfaces as its own error");
            fs::remove_file(import_state_path(&checkpoint_path)).unwrap();
            fs::remove_file(&checkpoint_path).unwrap();
        }

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn an_import_grant_drives_the_same_run_routes() {
        let input = import_input();
        let (plan, inspected) = import_grant_plan_and_inspected(&input);
        assert!(plan.through_import());
        let directory = test_directory("ingestion-import-grant");
        let checkpoint_path = directory.join("import.checkpoint.json");
        let (address, handle) = spawn_scripted_server(vec![
            ScriptedExchange::Respond(ingestion_run_response(
                201, "Created", &plan, &input, 0, "open",
            )),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 0, false, "open",
            )),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 1, false, "complete",
            )),
        ]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);

        let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
        let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
        let outcome = submit_ingestion_chunks(&drive, &mut started, None).unwrap();
        let requests = handle.join().unwrap();

        assert_eq!(requests.len(), 3);
        assert!(outcome.complete);
        assert_eq!(outcome.committed_items, 3);
        let (request_line, _, _) = request_parts(&requests[0]);
        assert!(request_line.starts_with("POST /v1/records/records/ingestion-runs"));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_run_blocked_by_its_import_authority_names_that_reason() {
        let input = import_input();
        let (plan, inspected) = import_grant_plan_and_inspected(&input);
        let directory = test_directory("ingestion-authority-blocked");
        let checkpoint_path = directory.join("import.checkpoint.json");
        staged_import(&plan, &inspected, &checkpoint_path, None);
        let (address, handle) = spawn_scripted_server(vec![ScriptedExchange::Respond(
            blocked_run_response(&plan, &input, "importAuthorityClosed"),
        )]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);

        let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
        let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
        let error = submit_ingestion_chunks(&drive, &mut started, None).unwrap_err();
        assert_eq!(handle.join().unwrap().len(), 1);
        assert!(
            matches!(
                error,
                DataLifecycleError::ImportRunBlocked(Some(
                    BRegIngestionBlockedReason::ImportAuthorityClosed
                ))
            ),
            "{error:?}"
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_blocked_chunk_answer_reads_the_run_to_name_its_reason() {
        let input = import_input();
        let (plan, inspected) = import_grant_plan_and_inspected(&input);
        let directory = test_directory("ingestion-blocked-answer");
        let checkpoint_path = directory.join("import.checkpoint.json");
        // The refusal carries a code and no cause; the run state names the
        // cause, so the drive reads it once and sends nothing further.
        let (address, handle) = spawn_scripted_server(vec![
            ScriptedExchange::Respond(ingestion_run_response(
                201, "Created", &plan, &input, 0, "open",
            )),
            ScriptedExchange::Respond(problem_response(
                BRegProblemCode::IngestionRunBlocked,
                "Conflict",
            )),
            ScriptedExchange::Respond(blocked_run_response(&plan, &input, "importAuthorityClosed")),
        ]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);

        let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
        let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
        let error = submit_ingestion_chunks(&drive, &mut started, None).unwrap_err();
        let requests = handle.join().unwrap();
        assert_eq!(requests.len(), 3);
        let (request_line, _, _) = request_parts(&requests[2]);
        assert!(request_line.starts_with("GET "), "{request_line}");
        assert!(
            matches!(
                error,
                DataLifecycleError::ImportRunBlocked(Some(
                    BRegIngestionBlockedReason::ImportAuthorityClosed
                ))
            ),
            "{error:?}"
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_refused_run_creation_says_whether_an_import_authority_is_in_play() {
        let input = import_input();
        for (through_import, (plan, inspected)) in [
            (true, import_grant_plan_and_inspected(&input)),
            (false, import_plan_and_inspected(&input)),
        ] {
            let directory = test_directory("ingestion-precondition");
            let checkpoint_path = directory.join("import.checkpoint.json");
            let (address, handle) = spawn_scripted_server(vec![ScriptedExchange::Respond(
                problem_response(BRegProblemCode::PreconditionFailed, "Precondition Failed"),
            )]);
            let base = parse_breg_url(&format!("http://{address}")).unwrap();
            let client =
                ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
            let drive = ingestion_drive(&plan, &inspected, &input, &client);

            let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
            let error = match load_or_start_ingestion(&drive, destinations) {
                Ok(_) => panic!("a refused run creation starts no import"),
                Err(error) => error,
            };
            assert_eq!(handle.join().unwrap().len(), 1);
            assert!(
                matches!(
                    error,
                    DataLifecycleError::IngestionRunPrecondition { through_import: found }
                        if found == through_import
                ),
                "{error:?}"
            );
            // No run exists, so no sidecar names one.
            assert!(!import_state_path(&checkpoint_path).exists());
            assert!(!checkpoint_path.exists());
            fs::remove_dir_all(directory).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_skips_temp_symlink_collision_and_refuses_final_symlink() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = test_directory("atomic-symlink");
        let canary = directory.join("canary.txt");
        let destination = directory.join("checkpoint.json");
        let final_symlink = directory.join("final-symlink.json");
        fs::write(&canary, b"unchanged").unwrap();

        let collided_sequence = DATA_WRITE_COUNTER.load(Ordering::Relaxed);
        let collided_temporary = directory.join(atomic_write_temporary_name(collided_sequence));
        std::os::unix::fs::symlink(&canary, &collided_temporary).unwrap();

        write_atomic_entry(
            &resolve_write_destination(&destination).unwrap(),
            b"checkpoint",
        )
        .unwrap();

        assert_eq!(fs::read(&destination).unwrap(), b"checkpoint");
        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read(&canary).unwrap(), b"unchanged");
        assert!(fs::symlink_metadata(&collided_temporary)
            .unwrap()
            .file_type()
            .is_symlink());

        std::os::unix::fs::symlink(&canary, &final_symlink).unwrap();
        assert!(matches!(
            write_atomic_entry(
                &resolve_write_destination(&final_symlink).unwrap(),
                b"must-not-follow"
            ),
            Err(DataLifecycleError::Output)
        ));
        assert_eq!(fs::read(&canary).unwrap(), b"unchanged");

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_publication_that_cannot_sync_its_directory_is_not_reported_as_written() {
        let directory = test_directory("publication-sync");
        let checkpoint = directory.join("export.checkpoint.json");
        let reserved = directory.join("records.jsonl");
        let checkpoint_entry = resolve_write_destination(&checkpoint).unwrap();
        let reserved_entry = resolve_write_destination(&reserved).unwrap();
        write_atomic_entry(&checkpoint_entry, b"first").unwrap();

        let guard = install_publication_sync_fault();
        assert!(matches!(
            write_atomic_entry(&checkpoint_entry, b"second"),
            Err(DataLifecycleError::Output)
        ));
        // The rename runs before the sync, so the bytes are already in place.
        // The refusal reports that the directory entry naming them is not
        // durable, which is the only honest thing to say once the rename ran.
        assert_eq!(fs::read(&checkpoint).unwrap(), b"second");
        assert!(matches!(
            write_atomic_create_new_entry(&reserved_entry, b"reserved"),
            Err(DataLifecycleError::Output)
        ));
        assert_eq!(fs::read(&reserved).unwrap(), b"reserved");

        drop(guard);
        write_atomic_entry(&checkpoint_entry, b"third").unwrap();
        assert_eq!(fs::read(&checkpoint).unwrap(), b"third");

        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bounded_regular_read_refuses_symlinks_and_growth_past_the_limit() {
        let directory = test_directory("bounded-read");
        let target = directory.join("token.txt");
        let symlink = directory.join("token-link.txt");
        fs::write(&target, b"token").unwrap();
        std::os::unix::fs::symlink(&target, &symlink).unwrap();

        assert!(read_bounded_regular(&symlink, MAX_TOKEN_BYTES).is_err());
        assert!(read_bounded_regular(&target, 4).is_err());
        assert_eq!(read_bounded_regular(&target, 5).unwrap(), b"token");

        fs::remove_dir_all(directory).unwrap();
    }

    /// Deterministic ancestor-swap regressions for the surfaces this module
    /// owns. They run wherever the descriptor-relative primitive exists.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    mod ancestor_swap {
        use super::*;
        use crate::safe_path::race_fixture::race_tree;

        #[test]
        fn bounded_reads_after_an_ancestor_swap_read_only_the_named_file() {
            let tree = race_tree();
            let named = tree.named("input.ndjson");
            fs::write(&named, b"genuine").unwrap();
            fs::write(tree.outside("input.ndjson"), b"attacker").unwrap();

            let guard = tree.arm();
            let bytes = read_bounded_regular(&named, MAX_TOKEN_BYTES).unwrap();
            drop(guard);

            assert_eq!(bytes, b"genuine");
            // The window is real: the same pathname now reaches the attacker
            // tree.
            assert_eq!(fs::read(&named).unwrap(), b"attacker");
        }

        #[test]
        fn a_checkpoint_write_after_an_ancestor_swap_publishes_only_in_the_named_tree() {
            let tree = race_tree();

            let guard = tree.arm();
            write_atomic_entry(
                &resolve_write_destination(&tree.named("export.checkpoint.json")).unwrap(),
                b"checkpoint",
            )
            .unwrap();
            drop(guard);

            assert_eq!(
                fs::read(tree.moved("export.checkpoint.json")).unwrap(),
                b"checkpoint"
            );
            assert_eq!(tree.outside_entries(), vec!["target".to_owned()]);
        }

        #[test]
        fn an_export_reservation_after_an_ancestor_swap_creates_nothing_outside_the_named_tree() {
            let tree = race_tree();

            let guard = tree.arm();
            write_atomic_create_new_entry(
                &resolve_write_destination(&tree.named("records.jsonl")).unwrap(),
                b"reserved",
            )
            .unwrap();
            drop(guard);

            assert_eq!(fs::read(tree.moved("records.jsonl")).unwrap(), b"reserved");
            assert_eq!(tree.outside_entries(), vec!["target".to_owned()]);
        }

        #[test]
        fn an_export_page_append_after_an_ancestor_swap_appends_only_to_the_named_file() {
            let tree = race_tree();
            let named = tree.named("records.jsonl");
            fs::write(&named, b"first\n").unwrap();
            fs::write(tree.outside("records.jsonl"), b"decoy\n").unwrap();

            let guard = tree.arm();
            let destination = resolve_write_destination(&named).unwrap();
            append_export_page(&destination, b"second\n").unwrap();
            drop(guard);

            assert_eq!(
                fs::read(tree.moved("records.jsonl")).unwrap(),
                b"first\nsecond\n"
            );
            assert_eq!(fs::read(tree.outside("records.jsonl")).unwrap(), b"decoy\n");
        }

        #[test]
        fn an_export_run_writes_every_page_and_checkpoint_in_the_tree_it_resolved() {
            let (plan, inspected) = export_plan_and_inspected();
            let tree = race_tree();
            let output_path = tree.named("records.jsonl");
            let checkpoint_path = tree.named("export.checkpoint.json");
            // The substitute tree carries an output file of its own, so a run
            // that resolved its paths again would append there rather than
            // refuse a missing file.
            fs::write(tree.outside("records.jsonl"), b"decoy\n").unwrap();

            let mut started =
                load_or_start_export(&plan, &inspected, &output_path, &checkpoint_path).unwrap();

            // The ancestor the run resolved is renamed away and a different
            // directory takes its place, so both operator pathnames reach the
            // substitute tree without meeting a symbolic link.
            fs::rename(
                tree.root().join("genuine"),
                tree.root().join("genuine-moved"),
            )
            .unwrap();
            fs::rename(tree.root().join("attacker"), tree.root().join("genuine")).unwrap();
            let substitute = tree.root().join("genuine/inner");

            let mut served = 0u32;
            run_export_pages(&plan, &inspected, &mut started, None, |_| {
                served += 1;
                let response = if served == 1 {
                    export_response("AA", Some("SERVER-CURSOR"))
                } else {
                    export_response("BB", None)
                };
                async move { Ok(response) }
            })
            .unwrap();

            // Both writes stay in the tree the run resolved, and the published
            // pair belongs together: the checkpoint accounts for exactly the
            // bytes the output holds.
            let output = fs::read(tree.moved("records.jsonl")).unwrap();
            assert_eq!(output.iter().filter(|byte| **byte == b'\n').count(), 2);
            assert_eq!(
                fs::read(tree.moved("export.checkpoint.json")).unwrap(),
                started.checkpoint.canonical_json().unwrap()
            );
            assert_eq!(started.checkpoint.output_length(), output.len() as u64);
            assert!(started.checkpoint.is_complete());

            // Nothing lands in the substitute tree.
            assert_eq!(
                fs::read(substitute.join("records.jsonl")).unwrap(),
                b"decoy\n"
            );
            let mut substituted: Vec<_> = fs::read_dir(&substitute)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            substituted.sort();
            assert_eq!(substituted, vec!["records.jsonl", "target"]);
        }

        #[test]
        fn an_import_run_writes_every_checkpoint_in_the_tree_it_resolved() {
            let input = import_input();
            let (plan, inspected) = import_plan_and_inspected(&input);
            let tree = race_tree();
            let checkpoint_path = tree.named("import.checkpoint.json");

            let (address, handle) = spawn_scripted_server(vec![
                ScriptedExchange::Respond(ingestion_run_response(
                    201, "Created", &plan, &input, 0, "open",
                )),
                ScriptedExchange::Respond(ingestion_submission_response(
                    &plan, &input, 0, false, "open",
                )),
                ScriptedExchange::Respond(ingestion_submission_response(
                    &plan, &input, 1, false, "complete",
                )),
            ]);
            let base = parse_breg_url(&format!("http://{address}")).unwrap();
            let client =
                ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
            let drive = ingestion_drive(&plan, &inspected, &input, &client);

            let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
            let mut started = load_or_start_ingestion(&drive, destinations).unwrap();

            // The ancestor the run resolved is renamed away and a different
            // directory takes its place, so the operator pathname reaches the
            // substitute tree without meeting a symbolic link.
            fs::rename(
                tree.root().join("genuine"),
                tree.root().join("genuine-moved"),
            )
            .unwrap();
            fs::rename(tree.root().join("attacker"), tree.root().join("genuine")).unwrap();
            let substitute = tree.root().join("genuine/inner");

            submit_ingestion_chunks(&drive, &mut started, None).unwrap();
            handle.join().unwrap();

            // The advanced checkpoint stays beside the state file that binds
            // it, in the tree the run resolved.
            assert!(started.checkpoint.is_complete());
            assert_eq!(
                fs::read(tree.moved("import.checkpoint.json")).unwrap(),
                started.checkpoint.canonical_json().unwrap()
            );
            assert!(tree.moved("import.checkpoint.json.state").exists());

            // Nothing lands in the substitute tree.
            let mut substituted: Vec<_> = fs::read_dir(&substitute)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            substituted.sort();
            assert_eq!(substituted, vec!["target"]);
        }

        #[test]
        fn an_export_state_read_after_an_ancestor_swap_reads_only_the_named_file() {
            let tree = race_tree();
            let named = tree.named("records.jsonl");
            let record = concat!(r#"{"domainData":{"code":"AA"},"recordId":"00000000-0000-4000-8000-000000000001","revisionId":"1"}"#, "\n").as_bytes();
            fs::write(&named, record).unwrap();
            // Bytes no export state can be built from, so reading the tree the
            // operator never named would fail rather than pass quietly.
            fs::write(tree.outside("records.jsonl"), b"not a record\n").unwrap();

            let guard = tree.arm();
            let file = SafeEntry::resolve(&named)
                .unwrap()
                .open_read_write()
                .unwrap();
            drop(guard);
            let state = read_export_output_prefix(&file, record.len() as u64).unwrap();

            assert!(format!("{state:?}").contains("record_count: 1"));
        }

        #[test]
        fn an_export_tail_discard_after_an_ancestor_swap_shortens_only_the_named_file() {
            let tree = race_tree();
            let named = tree.named("records.jsonl");
            let record = b"{\"id\":\"one\"}\n";
            let mut appended = record.to_vec();
            appended.extend_from_slice(b"{\"id\":\"two\"}\n");
            fs::write(&named, &appended).unwrap();
            fs::write(tree.outside("records.jsonl"), &appended).unwrap();

            let guard = tree.arm();
            let file = SafeEntry::resolve(&named)
                .unwrap()
                .open_read_write()
                .unwrap();
            drop(guard);
            file.set_len(record.len() as u64).unwrap();
            file.sync_all().unwrap();

            assert_eq!(fs::read(tree.moved("records.jsonl")).unwrap(), record);
            assert_eq!(fs::read(tree.outside("records.jsonl")).unwrap(), appended);
        }
    }

    #[test]
    fn export_paths_are_reserved_without_clobbering_a_concurrent_file() {
        let directory = test_directory("export-reservation");
        let output = directory.join("records.jsonl");
        let checkpoint = directory.join("export.checkpoint.json");
        let destinations = ExportDestinations::resolve(&output, &checkpoint).unwrap();

        fs::write(&checkpoint, b"concurrent-checkpoint").unwrap();
        assert!(matches!(
            reserve_export_paths(&destinations, b"initial-checkpoint"),
            Err(DataLifecycleError::Output)
        ));
        assert_eq!(fs::read(&output).unwrap(), b"");
        assert_eq!(fs::read(&checkpoint).unwrap(), b"concurrent-checkpoint");

        fs::remove_file(&output).unwrap();
        fs::remove_file(&checkpoint).unwrap();
        reserve_export_paths(&destinations, b"initial-checkpoint").unwrap();
        assert_eq!(fs::read(&output).unwrap(), b"");
        assert_eq!(fs::read(&checkpoint).unwrap(), b"initial-checkpoint");

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn export_http_refuses_a_development_peer_in_production() {
        let (plan, inspected) = export_plan_and_inspected();
        let client = build_data_http_client().unwrap();
        for (policy, accepted) in [
            (PeerPolicy::RefuseDevelopmentPeer, false),
            (PeerPolicy::AcceptDevelopmentPeer, true),
        ] {
            let scratch = tempfile::tempdir().unwrap();
            let output = scratch.path().join("records.jsonl");
            let checkpoint = scratch.path().join("export.json");
            let mut started =
                load_or_start_export(&plan, &inspected, &output, &checkpoint).unwrap();
            let body = export_page_bytes("AA", None);
            let mut wire = format!(
                "HTTP/1.1 200 OK\r\nRegistry-Posture: development\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            ).into_bytes();
            wire.extend(body);
            let (address, server) = spawn_one_response_server(wire);
            let base = parse_breg_url(&format!("http://{address}")).unwrap();
            let outcome = run_export_pages(&plan, &inspected, &mut started, Some(1), |request| {
                dispatch_http(&client, &base, "synthetic-export-token", request, policy)
            });
            server.join().unwrap();
            assert_eq!(outcome.is_ok(), accepted, "{outcome:?}");
            if let Err(error) = outcome {
                let report = crate::data_lifecycle_failure("data export", "data.export", error);
                assert_eq!(report.diagnostics[0].code, "data.export.development-peer");
            }
            assert_eq!(!fs::read(&output).unwrap().is_empty(), accepted);
        }
    }

    #[test]
    fn export_reloads_the_checkpoint_and_appends_only_the_next_page() {
        let (plan, inspected) = export_plan_and_inspected();
        let directory = test_directory("export-resume");
        let output_path = directory.join("records.jsonl");
        let checkpoint_path = directory.join("export.checkpoint.json");
        let mut started =
            load_or_start_export(&plan, &inspected, &output_path, &checkpoint_path).unwrap();

        let first = test_runtime()
            .block_on(execute_export_page(
                &plan,
                &mut started.checkpoint,
                PACKAGE,
                SCHEMA,
                &started.output_state,
                &started.resume_state,
                |_| async { Ok::<_, ()>(export_response("AA", Some("SERVER-CURSOR"))) },
            ))
            .unwrap()
            .unwrap();
        let (first_page, _, _) = first.into_parts();
        assert_eq!(
            first_page.as_slice(),
            concat!(
                r#"{"domainData":{"code":"AA"},"recordId":"00000000-0000-4000-8000-000000000001","#,
                r#""revisionId":"1"}"#,
                "\n",
            )
            .as_bytes()
        );
        append_export_page(&started.destinations.output, &first_page).unwrap();
        publish_checkpoint(&started);

        let mut resumed =
            load_or_start_export(&plan, &inspected, &output_path, &checkpoint_path).unwrap();
        let second = test_runtime()
            .block_on(execute_export_page(
                &plan,
                &mut resumed.checkpoint,
                PACKAGE,
                SCHEMA,
                &resumed.output_state,
                &resumed.resume_state,
                |request| async move {
                    assert!(request.path_and_query().contains("cursor=SERVER-CURSOR"));
                    Ok::<_, ()>(export_response("BB", None))
                },
            ))
            .unwrap()
            .unwrap();
        let (second_page, _, _) = second.into_parts();
        append_export_page(&resumed.destinations.output, &second_page).unwrap();

        let output = fs::read(&output_path).unwrap();
        assert_eq!(output.iter().filter(|byte| **byte == b'\n').count(), 2);
        DataExportOutputState::from_bytes(&output)
            .expect("appended output remains canonical JSONL");
        assert_eq!(resumed.checkpoint.completed_page_count(), 2);
        assert_eq!(resumed.checkpoint.record_count(), 2);
        assert!(resumed.checkpoint.is_complete());

        publish_checkpoint(&resumed);
        append_export_page(&resumed.destinations.output, b"{\"code\":\"TAMPERED\"}\n").unwrap();
        assert!(matches!(
            load_or_start_export(&plan, &inspected, &output_path, &checkpoint_path),
            Err(DataLifecycleError::Data(DataError::CheckpointMismatch))
        ));

        fs::remove_dir_all(directory).unwrap();
    }

    /// Drive one export page through the executor and append it to the output
    /// file, leaving the matching checkpoint publication to the caller. That
    /// gap is the interruption window these regressions exercise.
    fn append_one_export_page(
        plan: &DataExportPlan,
        started: &mut StartedExport,
        code: &str,
        next_cursor: Option<&str>,
    ) {
        let progress = test_runtime()
            .block_on(execute_export_page(
                plan,
                &mut started.checkpoint,
                PACKAGE,
                SCHEMA,
                &started.output_state,
                &started.resume_state,
                |_| {
                    let response = export_response(code, next_cursor);
                    async move { Ok::<_, ()>(response) }
                },
            ))
            .unwrap()
            .unwrap();
        let (page, next_output, next_resume) = progress.into_parts();
        append_export_page(&started.destinations.output, &page).unwrap();
        started.output_state = next_output;
        started.resume_state = next_resume;
    }

    /// Publish the checkpoint an export run has advanced to, through the
    /// destination that run resolved.
    fn publish_checkpoint(started: &StartedExport) {
        write_atomic_entry(
            &started.destinations.checkpoint,
            &started.checkpoint.canonical_json().unwrap(),
        )
        .unwrap();
    }

    /// One export with a single committed page: the output holds that page, the
    /// checkpoint records it, and the in-memory run is positioned to request
    /// the next one.
    struct CommittedExport {
        directory: PathBuf,
        output_path: PathBuf,
        checkpoint_path: PathBuf,
        started: StartedExport,
        committed_output: Vec<u8>,
        committed_checkpoint: Vec<u8>,
    }

    fn committed_export(
        plan: &DataExportPlan,
        inspected: &InspectedDataPackage,
        label: &str,
    ) -> CommittedExport {
        let directory = test_directory(label);
        let output_path = directory.join("records.jsonl");
        let checkpoint_path = directory.join("export.checkpoint.json");
        let mut started =
            load_or_start_export(plan, inspected, &output_path, &checkpoint_path).unwrap();
        append_one_export_page(plan, &mut started, "AA", Some("SERVER-CURSOR"));
        publish_checkpoint(&started);
        CommittedExport {
            committed_output: fs::read(&output_path).unwrap(),
            committed_checkpoint: fs::read(&checkpoint_path).unwrap(),
            directory,
            output_path,
            checkpoint_path,
            started,
        }
    }

    #[test]
    fn export_refuses_a_v048_committed_prefix_before_recovery_or_dispatch() {
        use sha2::{Digest, Sha256};

        let (plan, inspected) = export_plan_and_inspected();
        let committed = committed_export(&plan, &inspected, "export-v048-prefix");
        // v0.48.0 used the same checkpoint header and these canonical row keys.
        let legacy_prefix = concat!(
            r#"{"domainData":{"code":"AA"},"recordIdentifier":"00000000-0000-4000-8000-000000000001","#,
            r#""revisionIdentifier":"1"}"#,
            "\n",
        )
        .as_bytes();
        let mut checkpoint = parse_json_strict(&committed.committed_checkpoint).unwrap();
        checkpoint["outputLength"] = json!(legacy_prefix.len());
        checkpoint["outputPrefixDigest"] = json!(crate::hex_lower(&Sha256::digest(legacy_prefix)));
        let checkpoint_bytes = canonicalize_json(&checkpoint).unwrap();
        fs::write(&committed.checkpoint_path, &checkpoint_bytes).unwrap();

        // Leave an interrupted append that a successful resume would truncate.
        let mut output_bytes = legacy_prefix.to_vec();
        output_bytes.extend_from_slice(&committed.committed_output);
        fs::write(&committed.output_path, &output_bytes).unwrap();

        let mut dispatched = false;
        let outcome = load_or_start_export(
            &plan,
            &inspected,
            &committed.output_path,
            &committed.checkpoint_path,
        )
        .and_then(|mut started| {
            run_export_pages(&plan, &inspected, &mut started, Some(1), |_| {
                dispatched = true;
                async { Ok(export_response("BB", None)) }
            })
        });
        assert!(!dispatched);
        let error = outcome.expect_err("the older output format must be refused");
        let report = crate::data_lifecycle_failure("data export", "data.export", error);
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, "data.export.checkpoint.refused");
        assert!(diagnostic.message.contains("committed export row keys"));
        assert_eq!(fs::read(&committed.output_path).unwrap(), output_bytes);
        assert_eq!(
            fs::read(&committed.checkpoint_path).unwrap(),
            checkpoint_bytes
        );

        fs::remove_dir_all(committed.directory).unwrap();
    }

    #[test]
    fn export_resumes_after_a_page_append_without_its_checkpoint() {
        let (plan, inspected) = export_plan_and_inspected();
        let mut committed = committed_export(&plan, &inspected, "export-interrupted-append");

        // The process stops after the second page is appended and before the
        // checkpoint that records it is published.
        append_one_export_page(&plan, &mut committed.started, "BB", Some("SECOND-CURSOR"));
        assert!(fs::read(&committed.output_path).unwrap().len() > committed.committed_output.len());

        let mut recovered = load_or_start_export(
            &plan,
            &inspected,
            &committed.output_path,
            &committed.checkpoint_path,
        )
        .unwrap();

        assert_eq!(
            fs::read(&committed.output_path).unwrap(),
            committed.committed_output
        );
        assert_eq!(
            fs::read(&committed.checkpoint_path).unwrap(),
            committed.committed_checkpoint
        );
        assert_eq!(recovered.checkpoint.completed_page_count(), 1);
        assert_eq!(recovered.checkpoint.record_count(), 1);

        // The resumed run continues from the committed cursor rather than
        // starting the export again.
        let progress = test_runtime()
            .block_on(execute_export_page(
                &plan,
                &mut recovered.checkpoint,
                PACKAGE,
                SCHEMA,
                &recovered.output_state,
                &recovered.resume_state,
                |request| async move {
                    assert!(request.path_and_query().contains("cursor=SERVER-CURSOR"));
                    Ok::<_, ()>(export_response("BB", None))
                },
            ))
            .unwrap()
            .unwrap();
        let (page, _, _) = progress.into_parts();
        append_export_page(&recovered.destinations.output, &page).unwrap();
        publish_checkpoint(&recovered);

        let output = fs::read(&committed.output_path).unwrap();
        assert_eq!(output.iter().filter(|byte| **byte == b'\n').count(), 2);
        DataExportOutputState::from_bytes(&output).expect("the resumed output remains canonical");
        assert_eq!(recovered.checkpoint.record_count(), 2);
        assert!(recovered.checkpoint.is_complete());

        fs::remove_dir_all(committed.directory).unwrap();
    }

    #[test]
    fn export_resumes_after_a_refused_checkpoint_publication() {
        let (plan, inspected) = export_plan_and_inspected();
        let mut committed = committed_export(&plan, &inspected, "export-refused-checkpoint");

        append_one_export_page(&plan, &mut committed.started, "BB", Some("SECOND-CURSOR"));

        // Stand in for any checkpoint publication failure: the destination is
        // no longer a regular file, so the staged bytes are never renamed over
        // it and the committed checkpoint survives untouched.
        let held = committed.directory.join("export.checkpoint.json.held");
        fs::rename(&committed.checkpoint_path, &held).unwrap();
        fs::create_dir(&committed.checkpoint_path).unwrap();
        assert!(matches!(
            write_atomic_entry(
                &committed.started.destinations.checkpoint,
                &committed.started.checkpoint.canonical_json().unwrap()
            ),
            Err(DataLifecycleError::Output)
        ));
        fs::remove_dir(&committed.checkpoint_path).unwrap();
        fs::rename(&held, &committed.checkpoint_path).unwrap();
        assert_eq!(
            fs::read(&committed.checkpoint_path).unwrap(),
            committed.committed_checkpoint
        );

        let recovered = load_or_start_export(
            &plan,
            &inspected,
            &committed.output_path,
            &committed.checkpoint_path,
        )
        .unwrap();

        assert_eq!(
            fs::read(&committed.output_path).unwrap(),
            committed.committed_output
        );
        assert_eq!(recovered.checkpoint.completed_page_count(), 1);
        assert_eq!(recovered.checkpoint.record_count(), 1);
        assert!(!recovered.checkpoint.is_complete());

        fs::remove_dir_all(committed.directory).unwrap();
    }

    #[test]
    fn export_refuses_an_output_shorter_than_its_checkpoint() {
        let (plan, inspected) = export_plan_and_inspected();
        let committed = committed_export(&plan, &inspected, "export-short-output");

        let shortened = committed.committed_output[..committed.committed_output.len() - 1].to_vec();
        fs::write(&committed.output_path, &shortened).unwrap();

        assert!(matches!(
            load_or_start_export(
                &plan,
                &inspected,
                &committed.output_path,
                &committed.checkpoint_path
            ),
            Err(DataLifecycleError::Data(DataError::CheckpointMismatch))
        ));
        assert_eq!(fs::read(&committed.output_path).unwrap(), shortened);
        assert_eq!(
            fs::read(&committed.checkpoint_path).unwrap(),
            committed.committed_checkpoint
        );

        fs::remove_dir_all(committed.directory).unwrap();
    }

    #[test]
    fn export_refuses_an_altered_committed_prefix() {
        let (plan, inspected) = export_plan_and_inspected();
        let committed = committed_export(&plan, &inspected, "export-altered-prefix");

        // Same length, same canonical shape, different committed bytes.
        let altered = String::from_utf8(committed.committed_output.clone())
            .unwrap()
            .replace("\"AA\"", "\"AB\"");
        assert_ne!(altered.as_bytes(), committed.committed_output.as_slice());
        assert_eq!(altered.len(), committed.committed_output.len());
        fs::write(&committed.output_path, altered.as_bytes()).unwrap();

        assert!(matches!(
            load_or_start_export(
                &plan,
                &inspected,
                &committed.output_path,
                &committed.checkpoint_path
            ),
            Err(DataLifecycleError::Data(DataError::CheckpointMismatch))
        ));
        assert_eq!(
            fs::read(&committed.output_path).unwrap(),
            altered.as_bytes()
        );

        fs::remove_dir_all(committed.directory).unwrap();
    }

    #[test]
    fn export_refuses_a_substituted_checkpoint() {
        let (plan, inspected) = export_plan_and_inspected();
        let committed = committed_export(&plan, &inspected, "export-substituted-checkpoint");

        for (field, replacement) in [
            ("packageRevision", json!("other-package-revision")),
            (
                "outputPrefixDigest",
                json!("0000000000000000000000000000000000000000000000000000000000000000"),
            ),
            ("outputLength", json!(1)),
        ] {
            let mut substituted = parse_json_strict(&committed.committed_checkpoint).unwrap();
            substituted[field] = replacement;
            fs::write(
                &committed.checkpoint_path,
                canonicalize_json(&substituted).unwrap(),
            )
            .unwrap();

            assert!(matches!(
                load_or_start_export(
                    &plan,
                    &inspected,
                    &committed.output_path,
                    &committed.checkpoint_path
                ),
                Err(DataLifecycleError::Data(DataError::CheckpointMismatch))
            ));
            assert_eq!(
                fs::read(&committed.output_path).unwrap(),
                committed.committed_output
            );
        }

        fs::remove_dir_all(committed.directory).unwrap();
    }

    #[test]
    fn export_refuses_more_than_one_unrecorded_page() {
        let (plan, inspected) = export_plan_and_inspected();
        let committed = committed_export(&plan, &inspected, "export-oversized-tail");

        let mut oversized = committed.committed_output.clone();
        oversized.resize(
            committed.committed_output.len() + MAX_DATA_EXPORT_PAGE_BYTES + 1,
            b'x',
        );
        fs::write(&committed.output_path, &oversized).unwrap();

        assert!(matches!(
            load_or_start_export(
                &plan,
                &inspected,
                &committed.output_path,
                &committed.checkpoint_path
            ),
            Err(DataLifecycleError::Data(DataError::CheckpointMismatch))
        ));
        assert_eq!(fs::read(&committed.output_path).unwrap(), oversized);

        fs::remove_dir_all(committed.directory).unwrap();
    }

    #[test]
    fn export_refuses_anything_appended_after_a_complete_checkpoint() {
        let (plan, inspected) = export_plan_and_inspected();
        let mut committed = committed_export(&plan, &inspected, "export-complete-tail");

        append_one_export_page(&plan, &mut committed.started, "BB", None);
        publish_checkpoint(&committed.started);
        assert!(committed.started.checkpoint.is_complete());
        let complete_output = fs::read(&committed.output_path).unwrap();

        // The checkpoint that reports the export complete is published after
        // the last page, so no interrupted append can follow it.
        append_export_page(
            &committed.started.destinations.output,
            b"{\"code\":\"CC\"}\n",
        )
        .unwrap();
        assert!(matches!(
            load_or_start_export(
                &plan,
                &inspected,
                &committed.output_path,
                &committed.checkpoint_path
            ),
            Err(DataLifecycleError::Data(DataError::CheckpointMismatch))
        ));
        assert_eq!(
            fs::read(&committed.output_path).unwrap().len(),
            complete_output.len() + 14
        );

        fs::remove_dir_all(committed.directory).unwrap();
    }

    #[test]
    fn export_refuses_a_half_reserved_pair_by_naming_the_missing_file() {
        let (plan, inspected) = export_plan_and_inspected();
        let directory = test_directory("export-half-reserved");
        let output_path = directory.join("records.jsonl");
        let checkpoint_path = directory.join("export.checkpoint.json");

        // The reservation creates the empty output and then publishes the
        // first checkpoint, so a crash between the two leaves a zero-byte
        // output with no checkpoint.
        fs::write(&output_path, b"").unwrap();
        assert!(matches!(
            load_or_start_export(&plan, &inspected, &output_path, &checkpoint_path),
            Err(DataLifecycleError::ExportPair(
                ExportPairState::CheckpointMissing
            ))
        ));
        assert_eq!(fs::read(&output_path).unwrap(), b"");

        // The mirror image, an output removed while its checkpoint stayed, is
        // refused by the file it names instead.
        fs::remove_file(&output_path).unwrap();
        fs::write(&checkpoint_path, b"{}").unwrap();
        assert!(matches!(
            load_or_start_export(&plan, &inspected, &output_path, &checkpoint_path),
            Err(DataLifecycleError::ExportPair(
                ExportPairState::OutputMissing
            ))
        ));
        assert_eq!(fs::read(&checkpoint_path).unwrap(), b"{}");

        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_first_import_does_not_clobber_staged_state_or_checkpoint_collisions() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);
        let directory = test_directory("ingestion-collisions");
        let checkpoint_path = directory.join("import.checkpoint.json");
        let state_path = import_state_path(&checkpoint_path);

        fs::write(&state_path, b"existing-state").unwrap();
        let (address, handle) = spawn_scripted_server(vec![ScriptedExchange::Respond(
            ingestion_run_response(201, "Created", &plan, &input, 0, "open"),
        )]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);
        assert!(matches!(
            start_new_ingestion(
                &drive,
                ImportDestinations::resolve(&checkpoint_path).unwrap()
            ),
            Err(DataLifecycleError::Checkpoint)
        ));
        // The run was created, but no staged file was written over.
        assert_eq!(handle.join().unwrap().len(), 1);
        assert_eq!(fs::read(&state_path).unwrap(), b"existing-state");
        assert!(!checkpoint_path.try_exists().unwrap());
        fs::remove_file(&state_path).unwrap();

        fs::write(&checkpoint_path, b"existing-checkpoint").unwrap();
        let (address, handle) = spawn_scripted_server(vec![ScriptedExchange::Respond(
            ingestion_run_response(201, "Created", &plan, &input, 0, "open"),
        )]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);
        assert!(matches!(
            start_new_ingestion(
                &drive,
                ImportDestinations::resolve(&checkpoint_path).unwrap()
            ),
            Err(DataLifecycleError::Checkpoint)
        ));
        handle.join().unwrap();
        assert_eq!(fs::read(&checkpoint_path).unwrap(), b"existing-checkpoint");
        // The sidecar the run published names the created run, so a rerun
        // resumes it instead of orphaning it behind a fresh one.
        let state = read_import_state(
            &resolve_write_destination(&state_path).unwrap(),
            &state_path.display().to_string(),
            &plan,
        )
        .unwrap();
        assert_eq!(state.run_id, RUN_ID);

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_rerun_whose_checkpoint_file_is_missing_repairs_it_from_the_run() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);
        let directory = test_directory("ingestion-repair");
        let checkpoint_path = directory.join("import.checkpoint.json");
        // The sidecar survived a crash before the checkpoint published. The
        // run holds the committed boundary, so the rerun rebuilds the file
        // from the server instead of restarting the input.
        staged_import(&plan, &inspected, &checkpoint_path, None);
        let (address, handle) = spawn_scripted_server(vec![
            ScriptedExchange::Respond(ingestion_run_response(200, "OK", &plan, &input, 1, "open")),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 1, false, "complete",
            )),
        ]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);

        let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
        let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
        let outcome = submit_ingestion_chunks(&drive, &mut started, None).unwrap();
        handle.join().unwrap();

        assert!(outcome.complete);
        assert_eq!(outcome.committed_items, 3);
        assert!(started.checkpoint.is_complete());
        assert_eq!(
            fs::read(&checkpoint_path).unwrap(),
            started.checkpoint.canonical_json().unwrap()
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_checkpoint_without_its_sidecar_is_refused_and_never_outranks_the_run() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);

        // A checkpoint without its sidecar names no run to resume, so it is
        // refused before any request is sent.
        let directory = test_directory("ingestion-checkpoint-only");
        let checkpoint_path = directory.join("import.checkpoint.json");
        let state_path = import_state_path(&checkpoint_path);
        let checkpoint = DataImportCheckpoint::start(&plan, PACKAGE, SCHEMA).unwrap();
        fs::write(&checkpoint_path, checkpoint.canonical_json().unwrap()).unwrap();
        let (address, handle) = spawn_scripted_server(Vec::new());
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);
        assert!(matches!(
            load_or_start_ingestion(
                &drive,
                ImportDestinations::resolve(&checkpoint_path).unwrap()
            ),
            Err(DataLifecycleError::Checkpoint)
        ));
        assert!(handle.join().unwrap().is_empty());
        assert!(!state_path.try_exists().unwrap());
        fs::remove_dir_all(directory).unwrap();

        // A checkpoint that claims more chunks than the run committed is not
        // authority over it: the boundary is rebuilt from the run and the
        // chunk the run still expects is submitted.
        let directory = test_directory("ingestion-local-ahead");
        let checkpoint_path = directory.join("import.checkpoint.json");
        staged_import(&plan, &inspected, &checkpoint_path, Some(2));
        let (address, handle) = spawn_scripted_server(vec![
            ScriptedExchange::Respond(ingestion_run_response(200, "OK", &plan, &input, 1, "open")),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 1, false, "complete",
            )),
        ]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);

        let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
        let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
        let outcome = submit_ingestion_chunks(&drive, &mut started, None).unwrap();
        let requests = handle.join().unwrap();

        assert_eq!(requests.len(), 2);
        let (_, _, submission) = request_parts(&requests[1]);
        assert_eq!(submission["chunkIndex"], 1);
        assert!(outcome.complete);
        assert_eq!(
            fs::read(&checkpoint_path).unwrap(),
            started.checkpoint.canonical_json().unwrap()
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn data_http_client_does_not_follow_redirects() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let attempts_for_server = Arc::clone(&attempts);
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            attempts_for_server.fetch_add(1, AtomicOrdering::SeqCst);
            let request = read_http_request(&mut stream);
            assert!(String::from_utf8_lossy(&request).starts_with("POST /v1/records/records "));
            stream
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /redirect-target\r\nContent-Length: 0\r\n\r\n",
                )
                .unwrap();
            stream.flush().unwrap();

            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + StdDuration::from_millis(300);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut redirected, _)) => {
                        attempts_for_server.fetch_add(1, AtomicOrdering::SeqCst);
                        let _ = read_http_request(&mut redirected);
                        let _ = redirected
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nfollowed");
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(StdDuration::from_millis(10));
                    }
                    Err(error) => panic!("redirect listener failed: {error}"),
                }
            }
        });

        let client = build_data_http_client_with_timeouts(
            StdDuration::from_secs(30),
            StdDuration::from_secs(30),
        )
        .unwrap();
        let runtime = test_runtime();
        let response = runtime
            .block_on(async {
                client
                    .request(Method::POST, format!("http://{address}/v1/records/records"))
                    .header(AUTHORIZATION, "Bearer TEST-TOKEN")
                    .header(CONTENT_TYPE, "application/json")
                    .body("{}")
                    .send()
                    .await
            })
            .unwrap();

        // The redirect answer is returned, never followed: the exchange the
        // operator's token reached is the one that was answered.
        assert_eq!(response.status().as_u16(), 302);
        handle.join().unwrap();
        assert_eq!(attempts.load(AtomicOrdering::SeqCst), 1);
    }

    #[test]
    fn data_http_client_ignores_ambient_proxy_variables_in_an_isolated_process() {
        if std::env::var_os("BREGCTL_DATA_PROXY_CHILD").is_some() {
            return;
        }
        let status = Command::new(std::env::current_exe().unwrap())
            .env_remove("REGISTRY_STACK_POSTURE")
            .arg("--exact")
            .arg("data_lifecycle::tests::data_http_client_ignores_ambient_proxy_variables_child")
            .arg("--nocapture")
            .env("BREGCTL_DATA_PROXY_CHILD", "1")
            .env("HTTP_PROXY", "http://127.0.0.1:1")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .env("NO_PROXY", "")
            .env("http_proxy", "http://127.0.0.1:1")
            .env("https_proxy", "http://127.0.0.1:1")
            .env("all_proxy", "http://127.0.0.1:1")
            .env("no_proxy", "")
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn data_http_client_ignores_ambient_proxy_variables_child() {
        if std::env::var_os("BREGCTL_DATA_PROXY_CHILD").is_none() {
            return;
        }
        let (address, handle) = spawn_one_response_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ndirect".to_vec(),
        );
        let client = build_data_http_client_with_timeouts(
            StdDuration::from_secs(30),
            StdDuration::from_secs(30),
        )
        .unwrap();
        let runtime = test_runtime();
        let response = runtime
            .block_on(async { client.get(format!("http://{address}/direct")).send().await })
            .expect("the hardened data client connects directly");
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(
            runtime.block_on(read_data_http_body(response)).unwrap(),
            b"direct"
        );
        let request = handle.join().unwrap();
        assert!(String::from_utf8_lossy(&request).starts_with("GET /direct "));
    }

    #[test]
    fn data_http_client_applies_the_request_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_http_request(&mut stream);
            thread::sleep(StdDuration::from_millis(300));
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        });
        let client = build_data_http_client_with_timeouts(
            StdDuration::from_millis(50),
            StdDuration::from_millis(50),
        )
        .unwrap();
        let runtime = test_runtime();
        let started = Instant::now();
        let error = runtime
            .block_on(async { client.get(format!("http://{address}/slow")).send().await })
            .expect_err("the configured request timeout elapses");
        assert!(error.is_timeout());
        assert!(started.elapsed() < StdDuration::from_secs(1));
        handle.join().unwrap();
    }

    #[test]
    fn data_http_client_does_not_retry_failed_exchanges() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let attempts_for_server = Arc::clone(&attempts);
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            attempts_for_server.fetch_add(1, AtomicOrdering::SeqCst);
            let _ = read_http_request(&mut stream);
            drop(stream);

            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + StdDuration::from_millis(300);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut retry, _)) => {
                        attempts_for_server.fetch_add(1, AtomicOrdering::SeqCst);
                        let _ = read_http_request(&mut retry);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(StdDuration::from_millis(10));
                    }
                    Err(error) => panic!("retry listener failed: {error}"),
                }
            }
        });
        let client = build_data_http_client_with_timeouts(
            StdDuration::from_secs(30),
            StdDuration::from_secs(30),
        )
        .unwrap();
        let runtime = test_runtime();
        let error = runtime
            .block_on(async { client.get(format!("http://{address}/drop")).send().await })
            .expect_err("the failed exchange is not retried");
        assert!(!error.is_timeout());
        handle.join().unwrap();
        assert_eq!(attempts.load(AtomicOrdering::SeqCst), 1);
    }

    #[test]
    fn data_http_body_reader_rejects_oversized_content_length_before_body_read() {
        let response_bound = MAX_DATA_HTTP_RESPONSE_BYTES as u64;
        let advertised = response_bound + 1;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {advertised}\r\n\r\n"
        );
        let (address, handle) = spawn_one_response_server(response.into_bytes());
        let client = build_data_http_client_with_timeouts(
            StdDuration::from_secs(30),
            StdDuration::from_secs(30),
        )
        .unwrap();
        let runtime = test_runtime();
        let response = runtime
            .block_on(async {
                client
                    .get(format!("http://{address}/oversized"))
                    .send()
                    .await
            })
            .unwrap();
        let error = runtime
            .block_on(read_data_http_body(response))
            .expect_err("oversized content-length is rejected");

        assert!(matches!(
            error,
            registry_platform_httputil::BoundedReadError::ContentLengthExceeded {
                content_length,
                max_bytes
            } if content_length == advertised && max_bytes == response_bound
        ));
        let request = handle.join().unwrap();
        assert!(String::from_utf8_lossy(&request).starts_with("GET /oversized "));
    }

    #[test]
    fn max_chunks_bounds_one_operator_run_by_chunks_not_items() {
        let input = import_input();
        let (plan, inspected) = import_plan_and_inspected(&input);
        let directory = test_directory("ingestion-budget");
        let checkpoint_path = directory.join("import.checkpoint.json");
        let (address, handle) = spawn_scripted_server(vec![
            ScriptedExchange::Respond(ingestion_run_response(
                201, "Created", &plan, &input, 0, "open",
            )),
            ScriptedExchange::Respond(ingestion_submission_response(
                &plan, &input, 0, false, "open",
            )),
        ]);
        let base = parse_breg_url(&format!("http://{address}")).unwrap();
        let client =
            ingestion_client(&base, "TEST-TOKEN", PeerPolicy::RefuseDevelopmentPeer).unwrap();
        let drive = ingestion_drive(&plan, &inspected, &input, &client);

        let destinations = ImportDestinations::resolve(&checkpoint_path).unwrap();
        let mut started = load_or_start_ingestion(&drive, destinations).unwrap();
        let outcome = submit_ingestion_chunks(&drive, &mut started, Some(1)).unwrap();
        let requests = handle.join().unwrap();

        // One bounded operator run commits one chunk of two items and stops:
        // the budget counts chunks, so the remaining item stays due.
        assert_eq!(requests.len(), 2);
        assert!(!outcome.complete);
        assert_eq!(outcome.completed_chunk_count, 1);
        assert_eq!(outcome.committed_items, 2);
        assert_eq!(started.checkpoint.completed_chunk_count(), 1);
        assert_eq!(
            fs::read(&checkpoint_path).unwrap(),
            started.checkpoint.canonical_json().unwrap()
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn breg_urls_are_closed_and_remote_http_is_refused() {
        assert!(parse_breg_url("https://registry.example.test").is_ok());
        assert!(parse_breg_url("http://127.0.0.1:8080").is_ok());
        assert!(parse_breg_url("http://localhost:8080").is_ok());
        let prefixed = parse_breg_url("https://registry.example.test/deployment").unwrap();
        assert_eq!(
            data_endpoint(&prefixed, "/v1/records/people?accessProfile=operator")
                .unwrap()
                .as_str(),
            "https://registry.example.test/deployment/v1/records/people?accessProfile=operator"
        );

        for refused in [
            "http://registry.example.test",
            "https://user:pass@registry.example.test",
            "https://registry.example.test?x=1",
            "https://registry.example.test/#fragment",
            "https://registry.example.test/a//b",
            "file:///tmp/registry",
        ] {
            assert!(parse_breg_url(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn import_state_rejects_unknown_or_changed_binding_without_rendering_values() {
        let input = br#"{"operation":"create","data":{"code":"AA"}}
"#;
        let plan = DataImportPlan::from_jsonl(
            &compiled(),
            ENTITY,
            DataImportOperation::Create,
            PROFILE,
            input,
        )
        .unwrap();
        let directory = std::env::current_dir()
            .unwrap()
            .join(format!(".bregctl-data-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        let state_path = directory.join("import.state");
        let state = ImportState {
            api_version: IMPORT_STATE_API_VERSION.to_owned(),
            kind: IMPORT_STATE_KIND.to_owned(),
            package_revision: PACKAGE.to_owned(),
            schema_fingerprint: SCHEMA.to_owned(),
            entity_id: ENTITY.to_owned(),
            operation: DataImportOperation::Create,
            profile_id: PROFILE.to_owned(),
            input_digest: plan.input_digest().to_owned(),
            import_id: "018f06d6-0248-4c7f-8a7e-df9dfbd83d2c".to_owned(),
            run_id: RUN_ID.to_owned(),
        };
        let mut value = serde_json::to_value(&state).unwrap();
        value["unknownCredential"] = json!("SECRET-CANARY");
        fs::write(&state_path, canonicalize_json(&value).unwrap()).unwrap();

        let state_entry = resolve_write_destination(&state_path).unwrap();
        let state_file = state_path.display().to_string();
        let error = read_import_state(&state_entry, &state_file, &plan).unwrap_err();
        let DataLifecycleError::ImportStateDocument(report) = &error else {
            panic!("an unknown state member is a document refusal");
        };
        let diagnostic = &report.diagnostics()[0];
        assert_eq!(diagnostic.code, "config.unknown-key");
        assert_eq!(diagnostic.path, "/unknownCredential");
        assert_eq!(
            diagnostic
                .source
                .as_ref()
                .map(|source| source.file.as_str()),
            Some(state_file.as_str())
        );
        let rendered = format!("{error:?}");
        assert!(!rendered.contains("SECRET-CANARY"));
        assert!(!rendered.contains(PACKAGE));
        assert!(!rendered.contains(PROFILE));

        let mut changed: Value = serde_json::to_value(&state).unwrap();
        changed["profileId"] = json!("other-profile-canary");
        fs::write(&state_path, canonicalize_json(&changed).unwrap()).unwrap();
        assert!(matches!(
            read_import_state(&state_entry, &state_file, &plan),
            Err(DataLifecycleError::Checkpoint)
        ));
        fs::remove_dir_all(directory).unwrap();
    }
}
