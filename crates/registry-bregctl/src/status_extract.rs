// SPDX-License-Identifier: Apache-2.0
//! `bregctl data status-extract`: the status reconciliation extract.
//!
//! The command reads every current record of one Record type through BReg's
//! `:snapshot` route, as an ordinary authenticated client under one
//! export-enabled access profile, and writes the selector fields, the status
//! field, and the revision of each record as JSON Lines in the
//! `registry.evidence.status-reconciliation-extract/v1` format. The first page
//! captures a snapshot reference that every later page continues, so the whole
//! file describes one committed position. Before that first page, the
//! command compares the compiled registry revision BReg serves with the local
//! package's, so the profile checks it runs on the package describe the
//! profile BReg enforces.
//!
//! A consumer reads a record missing from a complete extract as a removed
//! record, so the command refuses every profile condition that would leave a
//! record out without saying so, and refuses the whole run rather than write
//! a partial file. Values are written as the Record API serves them; nothing
//! here normalises them.

use std::ffi::OsString;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use registry_breg::data::{StatusExtractPlan, StatusExtractPlanError};
use registry_breg_client::{
    BRegProblemCode, BRegRecordOptions, BRegSnapshotContinuation, BRegSnapshotListRequest,
    BRegSnapshotPage, BaseRegistryClient, BaseRegistryClientConfig, BaseRegistryClientError,
    BearerToken, PeerPolicy, PrivateKeyJwt, PrivateKeyJwtConfig, RegistryRecord, TokenError,
};
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::client::{
    ServiceBaseUrl, DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT,
};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::data_lifecycle::{
    create_write_temporary, data_runtime, inspect_data_package, parse_breg_url,
    read_owner_only_access_token, resolve_write_destination, sync_publication_parent,
    DataLifecycleError,
};
use crate::safe_path::{SafeDir, SafeEntry};
use crate::{
    diagnostic, report, tool_diagnostic, write_ctl_report, write_result, DataStatusExtractArgs,
    DiagnosticArtifact, FailureReport, OutputFormat, Refusal, SuggestedAction,
};

/// The format identifier every extract header carries.
pub(crate) const STATUS_EXTRACT_SCHEMA: &str = "registry.evidence.status-reconciliation-extract/v1";
/// The media type of an extract file.
pub(crate) const STATUS_EXTRACT_MEDIA_TYPE: &str =
    "application/vnd.registrystack.evidence.status-extract+jsonl";
/// The most record lines one extract holds.
const MAXIMUM_EXTRACT_RECORDS: u64 = 10_000_000;
/// The largest extract file, header and trailer included.
const MAXIMUM_EXTRACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// The largest private JWK file the command reads.
const MAXIMUM_CLIENT_KEY_BYTES: u64 = 64 * 1024;
/// The longest mapping handle and the longest projection member name.
const MAXIMUM_MAPPING_BYTES: usize = 128;
/// The longest publisher URI.
const MAXIMUM_PUBLISHER_BYTES: usize = 2048;
/// The largest page the Record API serves.
const MAXIMUM_API_PAGE_SIZE: u16 = 100;
const STATUS_EXTRACT_USER_AGENT: &str = "bregctl-status-extract";
const COMMAND: &str = "data status-extract";
const PREFIX: &str = "data.status-extract";

/// The private-key JWT settings, in the order a refusal names them.
const PRIVATE_KEY_JWT_FLAGS: [&str; 5] = [
    "--token-endpoint",
    "--client-id",
    "--issuer",
    "--resource",
    "--client-key-file",
];

/// Why an extract was refused. Every variant is value-free: it names a flag,
/// a profile part, a compiled field id, a compiled registry revision, or a
/// fixed protocol code.
#[derive(Debug)]
pub(crate) enum StatusExtractError {
    Data(DataLifecycleError),
    /// A `--field` or `--status-field` value is empty or holds a control
    /// character. Whether the Record type declares it is the plan's check.
    FieldName {
        flag: &'static str,
    },
    Mapping,
    Publisher,
    /// Neither token form is complete; the flags still missing from the
    /// private-key JWT form.
    TokenSettingsMissing(Vec<&'static str>),
    /// The private-key JWT client cannot be built as configured.
    TokenSettings(TokenError),
    ClientKey,
    /// The access token file is not an absolute, owner-only, single-link
    /// regular file holding one bearer token.
    AccessTokenFile,
    /// The production posture refuses a plain-HTTP token endpoint.
    TokenEndpointDevelopmentPeer,
    Plan(StatusExtractPlanError),
    /// The package given with `--package` compiles to another registry
    /// revision than the one BReg serves at `--breg-url`. Both are digests of
    /// compiled models, never record values.
    PackageMismatch {
        package: String,
        served: String,
    },
    OutputExists,
    /// BReg answered `503 source.unavailable`. An outage, a timeout, an audit
    /// failure and a snapshot refused after a history erasure share that
    /// answer, so the cause is never inferred from it.
    SnapshotUnavailable,
    Authentication,
    Token(TokenError),
    Refused {
        status: u16,
        code: Option<String>,
    },
    /// A record answer lacks this field, which the plan found readable.
    FieldAbsent {
        field: String,
    },
    Revision,
    RecordLimit,
    ByteLimit,
    /// The extract was published but its directory entry could not be made
    /// durable; `removed` says whether the published file was removed again.
    DirectorySync {
        removed: bool,
    },
    Response,
    Interrupted,
}

impl From<DataLifecycleError> for StatusExtractError {
    fn from(error: DataLifecycleError) -> Self {
        StatusExtractError::Data(error)
    }
}

/// What a completed extract reports. It names the file's identity and size,
/// never a value from it.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct StatusExtractOutcome {
    pub package_revision: String,
    /// The compiled registry revision BReg served, equal to the package's.
    pub registry_revision: String,
    pub entity_id: String,
    pub profile_id: String,
    pub extract_id: String,
    pub mapping: String,
    pub publisher: String,
    pub published_at: String,
    pub record_count: u64,
    pub byte_length: u64,
    pub sha256: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StatusExtractSuccessReport {
    ok: bool,
    command: &'static str,
    package_revision: String,
    registry_revision: String,
    #[serde(rename = "recordType")]
    entity_id: String,
    profile_id: String,
    extract_id: String,
    mapping: String,
    publisher: String,
    published_at: String,
    media_type: &'static str,
    record_count: u64,
    byte_length: u64,
    sha256: String,
}

/// Run the command for parsed arguments.
pub(crate) fn command(
    posture: registry_platform_config::DeclaredPosture,
    args: &DataStatusExtractArgs,
) -> Result<StatusExtractSuccessReport, Refusal> {
    let token = TokenSettings {
        access_token_file: args.access_token_file.as_deref(),
        token_endpoint: args.token_endpoint.as_deref(),
        client_id: args.client_id.as_deref(),
        issuer: args.issuer.as_deref(),
        resource: args.resource.as_deref(),
        scopes: &args.scopes,
        client_key_file: args.client_key_file.as_deref(),
    };
    let outcome = run(
        crate::peer_policy(posture),
        &StatusExtractRequest {
            package: &args.package,
            breg_url: &args.breg_url,
            token,
            entity: &args.entity,
            profile: &args.profile,
            fields: &args.fields,
            status_field: &args.status_field,
            publisher: &args.publisher,
            mapping: &args.mapping,
            output: &args.output,
        },
    )
    .map_err(refusal)?;
    Ok(StatusExtractSuccessReport {
        ok: true,
        command: COMMAND,
        package_revision: outcome.package_revision,
        registry_revision: outcome.registry_revision,
        entity_id: outcome.entity_id,
        profile_id: outcome.profile_id,
        extract_id: outcome.extract_id,
        mapping: outcome.mapping,
        publisher: outcome.publisher,
        published_at: outcome.published_at,
        media_type: STATUS_EXTRACT_MEDIA_TYPE,
        record_count: outcome.record_count,
        byte_length: outcome.byte_length,
        sha256: outcome.sha256,
    })
}

pub(crate) fn write_success(
    report: &StatusExtractSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> std::process::ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(std::io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        crate::render_report(
            &format!(
                "Wrote the status extract. {}.",
                report::counted_total(report.record_count, "record")
            ),
            &[
                ("extract", report.extract_id.clone()),
                ("mapping", report.mapping.clone()),
                ("publisher", report.publisher.clone()),
                ("published at", report.published_at.clone()),
                ("package revision", report.package_revision.clone()),
                ("registry revision", report.registry_revision.clone()),
                ("record type", report.entity_id.clone()),
                ("profile", report.profile_id.clone()),
                ("records", report.record_count.to_string()),
                ("bytes", report.byte_length.to_string()),
                ("sha256", report.sha256.clone()),
            ],
            stdout,
        )
    };
    write_result(result, stderr)
}

pub(crate) struct StatusExtractRequest<'a> {
    pub package: &'a Path,
    pub breg_url: &'a str,
    pub token: TokenSettings<'a>,
    pub entity: &'a str,
    pub profile: &'a str,
    /// The selector fields' compiled field ids.
    pub fields: &'a [String],
    /// The status field's compiled field id.
    pub status_field: &'a str,
    pub publisher: &'a str,
    pub mapping: &'a str,
    pub output: &'a Path,
}

/// The token flags as given. The command line makes the two forms exclusive;
/// [`Credentials::resolve`] checks that one of them is complete.
#[derive(Clone, Copy)]
pub(crate) struct TokenSettings<'a> {
    pub access_token_file: Option<&'a Path>,
    pub token_endpoint: Option<&'a str>,
    pub client_id: Option<&'a str>,
    pub issuer: Option<&'a str>,
    pub resource: Option<&'a str>,
    pub scopes: &'a [String],
    pub client_key_file: Option<&'a Path>,
}

pub(crate) fn run(
    peer_policy: PeerPolicy,
    request: &StatusExtractRequest<'_>,
) -> Result<StatusExtractOutcome, Vec<StatusExtractError>> {
    let (selectors, status) = check_arguments(request)?;
    let inspected = inspect_data_package(request.package).map_err(one)?;
    let plan = StatusExtractPlan::from_compiled(
        inspected.registry(),
        request.entity,
        request.profile,
        selectors,
        status,
    )
    .map_err(|errors| {
        errors
            .into_iter()
            .map(StatusExtractError::Plan)
            .collect::<Vec<_>>()
    })?;
    let breg_url = parse_breg_url(request.breg_url).map_err(one)?;
    let destination = resolve_write_destination(request.output).map_err(one)?;
    if destination
        .exists()
        .map_err(|_| one(DataLifecycleError::Output))?
    {
        return Err(vec![StatusExtractError::OutputExists]);
    }
    let credentials =
        Credentials::resolve(&request.token, peer_policy).map_err(|error| vec![error])?;
    let runtime = data_runtime().map_err(one)?;
    let mut client = credentials
        .client(&breg_url, peer_policy)
        .map_err(|error| vec![error])?;
    let registry_revision = runtime
        .block_on(served_registry_revision(
            &plan,
            &credentials,
            &breg_url,
            peer_policy,
            &mut client,
        ))
        .map_err(|error| vec![error])?;
    if registry_revision != inspected.registry().revision() {
        return Err(vec![StatusExtractError::PackageMismatch {
            package: inspected.registry().revision().to_owned(),
            served: registry_revision,
        }]);
    }

    // The client clock, read before the first snapshot request: every record
    // reflects the source at this instant or later. BReg's snapshot answer
    // carries no commit time to take instead.
    let published_at = published_at();
    let extract_id = extract_id(&published_at).map_err(|error| vec![error])?;
    let header = ExtractHeader {
        kind: "header",
        schema: STATUS_EXTRACT_SCHEMA,
        extract_id: &extract_id,
        publisher: request.publisher,
        mapping: request.mapping,
        published_at: &published_at,
    };
    let interrupted = InterruptFlag::register().map_err(|error| vec![error])?;
    let mut writer = ExtractWriter::create(destination, &header).map_err(|error| vec![error])?;
    runtime
        .block_on(read_snapshot(
            &plan,
            &credentials,
            &breg_url,
            peer_policy,
            &mut client,
            &mut writer,
            &interrupted,
        ))
        .map_err(|error| vec![error])?;
    if interrupted.raised() {
        return Err(vec![StatusExtractError::Interrupted]);
    }
    // The snapshot pages name no registry revision, so a package activated
    // after the check could have governed them with a profile the checks
    // never saw. Read the served revision again before the file is linked:
    // a refused run drops the writer, which leaves no file.
    let governing_revision = runtime
        .block_on(served_registry_revision(
            &plan,
            &credentials,
            &breg_url,
            peer_policy,
            &mut client,
        ))
        .map_err(|error| vec![error])?;
    if governing_revision != registry_revision {
        return Err(vec![StatusExtractError::PackageMismatch {
            package: inspected.registry().revision().to_owned(),
            served: governing_revision,
        }]);
    }
    let written = writer.finish().map_err(|error| vec![error])?;
    Ok(StatusExtractOutcome {
        package_revision: inspected.package_revision().to_owned(),
        registry_revision,
        entity_id: plan.entity_id().to_owned(),
        profile_id: plan.profile_id().to_owned(),
        extract_id,
        mapping: request.mapping.to_owned(),
        publisher: request.publisher.to_owned(),
        published_at,
        record_count: written.record_count,
        byte_length: written.byte_length,
        sha256: written.sha256,
    })
}

fn one(error: DataLifecycleError) -> Vec<StatusExtractError> {
    vec![StatusExtractError::Data(error)]
}

/// Check every argument that needs no package, and report every problem
/// found rather than the first.
fn check_arguments(
    request: &StatusExtractRequest<'_>,
) -> Result<(Vec<String>, String), Vec<StatusExtractError>> {
    let mut errors = Vec::new();
    if !request.fields.iter().all(|field| valid_field_name(field)) {
        errors.push(StatusExtractError::FieldName { flag: "--field" });
    }
    if !valid_field_name(request.status_field) {
        errors.push(StatusExtractError::FieldName {
            flag: "--status-field",
        });
    }
    if !valid_handle(request.mapping, MAXIMUM_MAPPING_BYTES) {
        errors.push(StatusExtractError::Mapping);
    }
    if !valid_publisher(request.publisher) {
        errors.push(StatusExtractError::Publisher);
    }
    if let Some(missing) = missing_token_settings(&request.token) {
        errors.push(StatusExtractError::TokenSettingsMissing(missing));
    }
    if errors.is_empty() {
        Ok((request.fields.to_vec(), request.status_field.to_owned()))
    } else {
        Err(errors)
    }
}

/// A compiled field id as given: nonempty, with no control character.
/// Whether the Record type declares it is the plan's check.
fn valid_field_name(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_control)
}

/// A handle as the Evidence authoring form spells one: a lowercase ASCII
/// letter, then lowercase letters, digits, `.`, `_`, or `-`.
fn valid_handle(value: &str, maximum: usize) -> bool {
    let bytes = value.as_bytes();
    matches!(bytes.first(), Some(b'a'..=b'z'))
        && bytes.len() <= maximum
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

/// An absolute URI, kept exactly as written: the consumer compares it with
/// the publisher it configured.
fn valid_publisher(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAXIMUM_PUBLISHER_BYTES
        && !value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        && url::Url::parse(value).is_ok()
}

/// The private-key JWT flags still missing when no access token file was
/// given, or `None` when one token form is complete.
fn missing_token_settings(settings: &TokenSettings<'_>) -> Option<Vec<&'static str>> {
    if settings.access_token_file.is_some() {
        return None;
    }
    let present = [
        settings.token_endpoint.is_some(),
        settings.client_id.is_some(),
        settings.issuer.is_some(),
        settings.resource.is_some(),
        settings.client_key_file.is_some(),
    ];
    let missing = PRIVATE_KEY_JWT_FLAGS
        .iter()
        .zip(present)
        .filter(|(_, present)| !present)
        .map(|(flag, _)| *flag)
        .collect::<Vec<_>>();
    (!missing.is_empty()).then_some(missing)
}

/// Where each page's bearer credential comes from. A fresh client is built
/// for a page BReg refused as unauthenticated, which rereads the token file or
/// requests a new token, once per page.
enum Credentials {
    File(std::path::PathBuf),
    PrivateKeyJwt(Box<PrivateKeyJwtSettings>),
}

struct PrivateKeyJwtSettings {
    token_endpoint: url::Url,
    client_id: String,
    issuer: String,
    resource: String,
    scopes: Vec<String>,
    client_key: PrivateJwk,
}

impl PrivateKeyJwtSettings {
    fn provider(&self) -> Result<PrivateKeyJwt, TokenError> {
        let mut config = PrivateKeyJwtConfig::new(
            self.token_endpoint.clone(),
            self.client_id.clone(),
            self.client_key.clone(),
        )
        .with_audience(self.issuer.clone())
        .with_resource(self.resource.clone())
        .with_attempt_timeout(DEFAULT_REQUEST_TIMEOUT)
        .with_connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .with_user_agent(STATUS_EXTRACT_USER_AGENT);
        if !self.scopes.is_empty() {
            config = config.with_scopes(self.scopes.iter().cloned());
        }
        PrivateKeyJwt::new(config)
    }
}

impl Credentials {
    /// Resolve the token form before any file is written, so a token setting
    /// that cannot work is refused before the first request.
    fn resolve(
        settings: &TokenSettings<'_>,
        peer_policy: PeerPolicy,
    ) -> Result<Self, StatusExtractError> {
        if let Some(path) = settings.access_token_file {
            read_owner_only_access_token(path).map_err(|_| StatusExtractError::AccessTokenFile)?;
            return Ok(Credentials::File(path.to_owned()));
        }
        let (
            Some(token_endpoint),
            Some(client_id),
            Some(issuer),
            Some(resource),
            Some(client_key_file),
        ) = (
            settings.token_endpoint,
            settings.client_id,
            settings.issuer,
            settings.resource,
            settings.client_key_file,
        )
        else {
            return Err(StatusExtractError::TokenSettingsMissing(
                missing_token_settings(settings).unwrap_or_default(),
            ));
        };
        let token_endpoint = url::Url::parse(token_endpoint).map_err(|_| {
            StatusExtractError::TokenSettings(TokenError::Configuration {
                reason: "the token endpoint is not a URL",
            })
        })?;
        // The token client itself admits HTTP to a loopback host; the
        // production posture refuses that development peer, as it does for
        // the BReg URL.
        if peer_policy == PeerPolicy::RefuseDevelopmentPeer && token_endpoint.scheme() != "https" {
            return Err(StatusExtractError::TokenEndpointDevelopmentPeer);
        }
        let jwt = PrivateKeyJwtSettings {
            token_endpoint,
            client_id: client_id.to_owned(),
            issuer: issuer.to_owned(),
            resource: resource.to_owned(),
            scopes: settings.scopes.to_vec(),
            client_key: read_client_key(client_key_file)?,
        };
        jwt.provider().map_err(StatusExtractError::TokenSettings)?;
        Ok(Credentials::PrivateKeyJwt(Box::new(jwt)))
    }

    fn client(
        &self,
        base: &ServiceBaseUrl,
        peer_policy: PeerPolicy,
    ) -> Result<BaseRegistryClient, StatusExtractError> {
        let config = BaseRegistryClientConfig::new(base.as_url().clone(), peer_policy)
            .with_attempt_timeout(DEFAULT_REQUEST_TIMEOUT)
            .with_connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .with_user_agent(STATUS_EXTRACT_USER_AGENT);
        match self {
            Credentials::File(path) => {
                let token = read_owner_only_access_token(path)
                    .map_err(|_| StatusExtractError::AccessTokenFile)?;
                let token = BearerToken::new(token).map_err(|_| DataLifecycleError::Token)?;
                let client =
                    BaseRegistryClient::new(config).map_err(|_| DataLifecycleError::BRegUrl)?;
                Ok(client.with_bearer_token(token))
            }
            Credentials::PrivateKeyJwt(jwt) => {
                let provider = jwt.provider().map_err(StatusExtractError::TokenSettings)?;
                BaseRegistryClient::new(config.with_token_provider(Arc::new(provider)))
                    .map_err(|_| StatusExtractError::Data(DataLifecycleError::BRegUrl))
            }
        }
    }
}

/// Read the client's private JWK from an absolute, owner-only regular file.
fn read_client_key(path: &Path) -> Result<PrivateJwk, StatusExtractError> {
    if !path.is_absolute() {
        return Err(StatusExtractError::ClientKey);
    }
    let bytes = Zeroizing::new(
        crate::local_files::read(path, MAXIMUM_CLIENT_KEY_BYTES)
            .map_err(|_| StatusExtractError::ClientKey)?,
    );
    let text = std::str::from_utf8(&bytes).map_err(|_| StatusExtractError::ClientKey)?;
    PrivateJwk::parse(text).map_err(|_| StatusExtractError::ClientKey)
}

/// The client's UTC clock, read once before the first request and truncated
/// to the second, so every record reflects the source at this instant or
/// later.
fn published_at() -> String {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero is a valid nanosecond")
        .format(&Rfc3339)
        .expect("a UTC instant formats as RFC 3339")
}

/// `<publishedAt without separators>-<16 random hex digits>`, inside the
/// header's `[A-Za-z0-9._-]{1,128}` grammar.
fn extract_id(published_at: &str) -> Result<String, StatusExtractError> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|_| DataLifecycleError::Runtime)?;
    let stamp = published_at
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>();
    let suffix = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(format!("{stamp}-{suffix}"))
}

/// SIGINT and SIGTERM stop the run at the next page boundary instead of
/// ending the process, so the run removes its temporary before it exits.
struct InterruptFlag {
    raised: Arc<AtomicBool>,
    registrations: Vec<signal_hook::SigId>,
}

impl InterruptFlag {
    fn register() -> Result<Self, StatusExtractError> {
        let raised = Arc::new(AtomicBool::new(false));
        let mut registrations = Vec::new();
        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            registrations.push(
                signal_hook::flag::register(signal, Arc::clone(&raised))
                    .map_err(|_| DataLifecycleError::Runtime)?,
            );
        }
        Ok(Self {
            raised,
            registrations,
        })
    }

    fn raised(&self) -> bool {
        self.raised.load(Ordering::SeqCst)
    }
}

impl Drop for InterruptFlag {
    fn drop(&mut self) {
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

/// The compiled registry revision BReg serves at `/v1/registry` to the
/// extract's profile. It is a digest over the compiled model, access
/// profiles and disclosure conditions included, so it equals the local
/// package's revision only when the plan's checks describe the profile BReg
/// enforces.
async fn served_registry_revision(
    plan: &StatusExtractPlan,
    credentials: &Credentials,
    base: &ServiceBaseUrl,
    peer_policy: PeerPolicy,
    client: &mut BaseRegistryClient,
) -> Result<String, StatusExtractError> {
    let document = with_one_reauthentication(
        client,
        || credentials.client(base, peer_policy),
        async |client: &BaseRegistryClient| client.registry_metadata(Some(plan.profile_id())).await,
    )
    .await?;
    served_revision_from(document.value.as_bytes())
}

/// The `revision` member of a Registry Metadata document.
fn served_revision_from(document: &[u8]) -> Result<String, StatusExtractError> {
    serde_json::from_slice::<Value>(document)
        .ok()
        .and_then(|document| document.get("revision")?.as_str().map(str::to_owned))
        .filter(|revision| !revision.is_empty())
        .ok_or(StatusExtractError::Response)
}

/// Read every page of one snapshot into the writer. The first request
/// captures the snapshot reference; every later page continues it.
async fn read_snapshot(
    plan: &StatusExtractPlan,
    credentials: &Credentials,
    base: &ServiceBaseUrl,
    peer_policy: PeerPolicy,
    client: &mut BaseRegistryClient,
    writer: &mut ExtractWriter,
    interrupted: &InterruptFlag,
) -> Result<(), StatusExtractError> {
    let request = BRegSnapshotListRequest::default()
        .options(
            BRegRecordOptions::default()
                .select(plan.api_fields())
                .and_then(|options| options.access_profile(plan.profile_id()))
                .map_err(|_| StatusExtractError::Response)?,
        )
        .limit(u32::from(
            plan.maximum_page_size().clamp(1, MAXIMUM_API_PAGE_SIZE),
        ))
        .map_err(|_| StatusExtractError::Response)?;
    let mut continuation: Option<BRegSnapshotContinuation> = None;
    loop {
        if interrupted.raised() {
            return Err(StatusExtractError::Interrupted);
        }
        let page = with_one_reauthentication(
            client,
            || credentials.client(base, peer_policy),
            async |client: &BaseRegistryClient| match &continuation {
                None => {
                    client
                        .list_snapshot_records(plan.record_route(), &request)
                        .await
                }
                Some(continuation) => client.continue_snapshot_list(continuation).await,
            },
        )
        .await?;
        let BRegSnapshotPage {
            value,
            continuation: next,
            ..
        } = page.value;
        for record in &value.items {
            writer.record(&record_line(plan, record)?)?;
        }
        match next {
            Some(next) => continuation = Some(next),
            None => return Ok(()),
        }
    }
}

/// Send one page request; when BReg refuses it as unauthenticated, build a
/// fresh client, which rereads the token file or requests a new token, and
/// send it once more. A second refusal ends the run.
async fn with_one_reauthentication<Client, T>(
    client: &mut Client,
    fresh: impl FnOnce() -> Result<Client, StatusExtractError>,
    fetch: impl AsyncFn(&Client) -> Result<T, BaseRegistryClientError>,
) -> Result<T, StatusExtractError> {
    match fetch(client).await {
        Ok(value) => Ok(value),
        Err(error) if error.status() == Some(401) => {
            *client = fresh()?;
            fetch(client).await.map_err(read_error)
        }
        Err(error) => Err(read_error(error)),
    }
}

fn read_error(error: BaseRegistryClientError) -> StatusExtractError {
    if let BaseRegistryClientError::Token(error) = error {
        return StatusExtractError::Token(error);
    }
    match (error.status(), error.problem_code()) {
        (_, Some(BRegProblemCode::SourceUnavailable)) => StatusExtractError::SnapshotUnavailable,
        (Some(401), _) => StatusExtractError::Authentication,
        (Some(status), _) => StatusExtractError::Refused {
            status,
            code: error.problem_code_str().map(str::to_owned),
        },
        (None, _) => match error {
            BaseRegistryClientError::DevelopmentPeer => {
                StatusExtractError::Data(DataLifecycleError::DevelopmentPeer)
            }
            BaseRegistryClientError::Transport { .. } => {
                StatusExtractError::Data(DataLifecycleError::Transport)
            }
            _ => StatusExtractError::Response,
        },
    }
}

/// One record line: the revision as a JSON integer, and exactly the selector
/// fields and the status field under their compiled field ids, with values as
/// the Record API serves them.
fn record_line(
    plan: &StatusExtractPlan,
    record: &RegistryRecord,
) -> Result<Vec<u8>, StatusExtractError> {
    let revision = parse_revision(&record.revision_id)?;
    let mut projection = Map::new();
    for member in plan.members() {
        // A null value is written as null, as a Record hook carries it; the
        // consumer decides what it means. An absent member is refused: the
        // plan checked the profile reads it, so its absence is a malformed
        // answer, and writing the line would drop a member silently.
        let value = record.domain_data.get(member.api_field()).ok_or_else(|| {
            StatusExtractError::FieldAbsent {
                field: member.field_id().to_owned(),
            }
        })?;
        projection.insert(member.projection_name().to_owned(), value.clone());
    }
    let mut line = serde_json::to_vec(&ExtractRecord {
        kind: "record",
        revision,
        projection: &projection,
    })
    .map_err(|_| StatusExtractError::Response)?;
    line.push(b'\n');
    Ok(line)
}

/// The Record API serves `revisionId` as a decimal string; the extract
/// writes it as an integer from 1 through `i64::MAX`.
fn parse_revision(value: &str) -> Result<i64, StatusExtractError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(StatusExtractError::Revision);
    }
    value
        .parse::<i64>()
        .ok()
        .filter(|revision| *revision >= 1)
        .ok_or(StatusExtractError::Revision)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExtractHeader<'a> {
    kind: &'static str,
    schema: &'static str,
    extract_id: &'a str,
    publisher: &'a str,
    mapping: &'a str,
    published_at: &'a str,
}

#[derive(Serialize)]
struct ExtractRecord<'a> {
    kind: &'static str,
    revision: i64,
    projection: &'a Map<String, Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExtractTrailer {
    kind: &'static str,
    record_count: u64,
}

#[derive(Debug)]
struct WrittenExtract {
    record_count: u64,
    byte_length: u64,
    sha256: String,
}

/// The owner-only temporary an extract is written to beside its target. The
/// target appears only after the trailer is durable, through a link that
/// refuses an existing entry, and a run that stops before that removes the
/// temporary when the writer drops.
struct ExtractWriter {
    destination: SafeEntry,
    temporary: Option<OsString>,
    file: Option<BufWriter<File>>,
    digest: Sha256,
    byte_length: u64,
    record_count: u64,
}

impl ExtractWriter {
    fn create(
        destination: SafeEntry,
        header: &ExtractHeader<'_>,
    ) -> Result<Self, StatusExtractError> {
        let (temporary, file) = create_write_temporary(destination.parent())?;
        let mut writer = Self {
            destination,
            temporary: Some(temporary),
            file: Some(BufWriter::new(file)),
            digest: Sha256::new(),
            byte_length: 0,
            record_count: 0,
        };
        let mut line = serde_json::to_vec(header).map_err(|_| StatusExtractError::Response)?;
        line.push(b'\n');
        writer.write(&line)?;
        Ok(writer)
    }

    fn record(&mut self, line: &[u8]) -> Result<(), StatusExtractError> {
        if self.record_count >= MAXIMUM_EXTRACT_RECORDS {
            return Err(StatusExtractError::RecordLimit);
        }
        self.write(line)?;
        self.record_count += 1;
        Ok(())
    }

    fn write(&mut self, line: &[u8]) -> Result<(), StatusExtractError> {
        let length = u64::try_from(line.len()).map_err(|_| StatusExtractError::ByteLimit)?;
        let byte_length = self
            .byte_length
            .checked_add(length)
            .filter(|total| *total <= MAXIMUM_EXTRACT_BYTES)
            .ok_or(StatusExtractError::ByteLimit)?;
        self.file
            .as_mut()
            .ok_or(DataLifecycleError::Output)?
            .write_all(line)
            .map_err(|_| DataLifecycleError::Output)?;
        self.digest.update(line);
        self.byte_length = byte_length;
        Ok(())
    }

    /// Write the trailer, make the file durable, publish it under the target
    /// name without replacing anything there, and make the directory entry
    /// durable.
    fn finish(self) -> Result<WrittenExtract, StatusExtractError> {
        self.finish_with(sync_publication_parent)
    }

    /// [`Self::finish`] with the directory sync given, so a test can make it
    /// fail. A published file whose directory entry cannot be made durable
    /// is removed again: the run reports a refusal, and a refusal leaves no
    /// output.
    fn finish_with(
        mut self,
        sync_parent: impl FnOnce(&SafeDir) -> Result<(), DataLifecycleError>,
    ) -> Result<WrittenExtract, StatusExtractError> {
        let mut trailer = serde_json::to_vec(&ExtractTrailer {
            kind: "trailer",
            record_count: self.record_count,
        })
        .map_err(|_| StatusExtractError::Response)?;
        trailer.push(b'\n');
        self.write(&trailer)?;
        let file = self
            .file
            .take()
            .ok_or(DataLifecycleError::Output)?
            .into_inner()
            .map_err(|_| DataLifecycleError::Output)?;
        file.sync_all().map_err(|_| DataLifecycleError::Output)?;
        drop(file);
        let temporary = self.temporary.take().ok_or(DataLifecycleError::Output)?;
        // The link refuses an existing target; the temporary name is removed
        // either way.
        self.destination.publish_new_from(&temporary).map_err(|_| {
            match self.destination.exists() {
                Ok(true) => StatusExtractError::OutputExists,
                _ => StatusExtractError::Data(DataLifecycleError::Output),
            }
        })?;
        if sync_parent(self.destination.parent()).is_err() {
            return Err(StatusExtractError::DirectorySync {
                removed: self.destination.remove_file().is_ok(),
            });
        }
        let digest = std::mem::take(&mut self.digest).finalize();
        Ok(WrittenExtract {
            record_count: self.record_count,
            byte_length: self.byte_length,
            sha256: digest.iter().map(|byte| format!("{byte:02x}")).collect(),
        })
    }
}

impl Drop for ExtractWriter {
    fn drop(&mut self) {
        drop(self.file.take());
        if let Some(temporary) = self.temporary.take() {
            // Drop has no caller to return the failure to, so it is written
            // to standard error, naming the temporary file and nothing it holds.
            if self.destination.parent().remove_file(&temporary).is_err() {
                eprintln!(
                    "warning: bregctl could not remove the temporary file {} beside the output; remove it by hand",
                    temporary.to_string_lossy()
                );
            }
        }
    }
}

/// The command's refusal: one diagnostic for each problem found.
fn refusal(errors: Vec<StatusExtractError>) -> Refusal {
    Refusal::Tool(FailureReport {
        ok: false,
        command: COMMAND,
        diagnostics: errors.into_iter().flat_map(diagnostics).collect(),
    })
}

fn diagnostics(error: StatusExtractError) -> Vec<crate::ToolDiagnostic> {
    use StatusExtractError as E;
    let arguments = |code: &str, path: &str, message: String| {
        tool_diagnostic(
            diagnostic(&format!("{PREFIX}.{code}"), path, &message),
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        )
    };
    let transport = |code: &str, path: &str, message: String, action: SuggestedAction| {
        tool_diagnostic(
            diagnostic(&format!("{PREFIX}.{code}"), path, &message),
            DiagnosticArtifact::DataTransport,
            action,
        )
    };
    let operation = |code: &str, path: &str, message: String| {
        tool_diagnostic(
            diagnostic(&format!("{PREFIX}.{code}"), path, &message),
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataBinding,
        )
    };
    let recovery = |text: &str| SuggestedAction::RuntimeRecovery(text.to_owned());
    let diagnostic = match error {
        E::Data(error) => {
            return crate::data_lifecycle_failure(COMMAND, PREFIX, error).diagnostics;
        }
        E::FieldName { flag } => arguments(
            "field.invalid",
            flag.trim_start_matches('-'),
            format!("{flag} takes a nonempty compiled field id with no control character"),
        ),
        E::Mapping => arguments(
            "mapping.invalid",
            "mapping",
            format!(
                "--mapping is not a handle: a lowercase letter, then at most {} lowercase letters, digits, '.', '_' or '-'",
                MAXIMUM_MAPPING_BYTES - 1
            ),
        ),
        E::Publisher => arguments(
            "publisher.invalid",
            "publisher",
            format!(
                "--publisher must be an absolute URI of at most {MAXIMUM_PUBLISHER_BYTES} bytes with no spaces"
            ),
        ),
        E::TokenSettingsMissing(missing) => arguments(
            "token-settings.missing",
            "tokenSettings",
            format!(
                "supply --access-token-file, or every private-key JWT setting; missing: {}",
                missing.join(", ")
            ),
        ),
        E::TokenSettings(error) => arguments(
            "token-settings.refused",
            "tokenSettings",
            format!("the private-key JWT settings were refused: {error}"),
        ),
        E::ClientKey => arguments(
            "client-key.refused",
            "clientKeyFile",
            "--client-key-file must be an absolute, owner-only regular file holding one private JWK".to_owned(),
        ),
        E::AccessTokenFile => arguments(
            "access-token-file.refused",
            "accessTokenFile",
            "--access-token-file must be an absolute, owner-only, single-link regular file holding one bearer token".to_owned(),
        ),
        E::TokenEndpointDevelopmentPeer => tool_diagnostic(
            diagnostic(
                &format!("{PREFIX}.development-peer"),
                "tokenEndpoint",
                "the token endpoint uses plain HTTP, which only the development posture admits",
            ),
            DiagnosticArtifact::DataTransport,
            SuggestedAction::PostureRecovery(
                "Use an HTTPS token endpoint, or declare development with --posture development.",
            ),
        ),
        E::Plan(error) => plan_diagnostic(error),
        E::PackageMismatch { package, served } => tool_diagnostic(
            diagnostic(
                &format!("{PREFIX}.package-mismatch"),
                "package",
                &format!(
                    "the package given with --package compiles to registry revision {package}, but BReg at --breg-url serves {served}, so the profile checks do not describe the profile BReg enforces"
                ),
            ),
            DiagnosticArtifact::DataOperation,
            recovery("Point --package at the package BReg has activated, or --breg-url at the registry the package was built for."),
        ),
        E::OutputExists => tool_diagnostic(
            diagnostic(
                &format!("{PREFIX}.output.exists"),
                "output",
                "the output file already exists; the command never replaces a file",
            ),
            DiagnosticArtifact::DataOperation,
            recovery("Name a new output file, or move the existing one away first."),
        ),
        E::SnapshotUnavailable => transport(
            "snapshot.unavailable",
            "snapshot",
            "BReg answered a read with source.unavailable; no extract was written".to_owned(),
            recovery("Retry when BReg is available. The BReg runtime's logs name the cause."),
        ),
        E::Authentication => transport(
            "authentication.refused",
            "accessToken",
            "BReg refused the bearer credential, including the fresh one requested after the first refusal".to_owned(),
            SuggestedAction::VerifyDataTransport,
        ),
        E::Token(error) => {
            let unavailable = matches!(
                error,
                TokenError::Transport { .. } | TokenError::Unavailable | TokenError::Protocol { .. }
            );
            transport(
                if unavailable {
                    "token.unavailable"
                } else {
                    "token.refused"
                },
                "tokenSettings",
                format!("no access token was issued: {error}"),
                SuggestedAction::VerifyDataTransport,
            )
        }
        E::Refused { status, code } => transport(
            if status >= 500 {
                "read.unavailable"
            } else {
                "read.refused"
            },
            "snapshot",
            match code {
                Some(code) => format!("BReg refused the snapshot read: status {status}, code {code}"),
                None => format!("BReg refused the snapshot read: status {status}"),
            },
            SuggestedAction::VerifyDataTransport,
        ),
        E::FieldAbsent { field } => operation(
            "record.field-absent",
            "projection",
            format!("BReg answered a record without the field {field}, which the profile reads, so no line can be written for it"),
        ),
        E::Revision => transport(
            "response.invalid",
            "revision",
            "a record's revisionId is not a decimal integer from 1 through 9223372036854775807".to_owned(),
            SuggestedAction::VerifyDataTransport,
        ),
        E::RecordLimit => operation(
            "limit.records",
            "recordCount",
            format!("the extract would hold more than {MAXIMUM_EXTRACT_RECORDS} records"),
        ),
        E::ByteLimit => operation(
            "limit.bytes",
            "byteLength",
            format!("the extract would be larger than {MAXIMUM_EXTRACT_BYTES} bytes"),
        ),
        E::DirectorySync { removed } => tool_diagnostic(
            diagnostic(
                &format!("{PREFIX}.output.unavailable"),
                "output",
                if removed {
                    "the output directory could not be synced after the extract was published, so the extract was removed again"
                } else {
                    "the output directory could not be synced after the extract was published, and removing the extract failed: the file at --output is not durable and must not be used"
                },
            ),
            DiagnosticArtifact::DataOperation,
            recovery(if removed {
                "Check the output file system, then run the extract again."
            } else {
                "Delete the file at --output, check the output file system, then run the extract again."
            }),
        ),
        E::Response => transport(
            "response.invalid",
            "snapshot",
            "the snapshot answer does not satisfy the Record API contract".to_owned(),
            SuggestedAction::VerifyDataTransport,
        ),
        E::Interrupted => transport(
            "run.unavailable",
            "run",
            "the run was interrupted; no extract was written".to_owned(),
            recovery("Run the extract again."),
        ),
    };
    vec![diagnostic]
}

fn plan_diagnostic(error: StatusExtractPlanError) -> crate::ToolDiagnostic {
    use StatusExtractPlanError as P;
    let (code, path) = match &error {
        P::UnknownRecordType => ("record-type.unknown", "recordType"),
        P::UnknownProfile => ("profile.unknown", "profile"),
        P::DuplicateField(_) => ("field.duplicate", "field"),
        P::ExportNotAllowed => ("profile.export-not-allowed", "profile"),
        P::SnapshotNotGranted => ("profile.snapshot-not-granted", "profile"),
        P::RequiredFilters => ("profile.required-filters", "profile"),
        P::RowBoundaries => ("profile.row-boundaries", "profile"),
        P::MembershipBoundaries => ("profile.membership-boundaries", "profile"),
        P::ConsentRequirement => ("profile.consent-requirement", "profile"),
        P::ActingFor => ("profile.acting-for", "profile"),
        P::TaskGrant => ("profile.task-grant", "profile"),
        P::RecordDisclosureCondition(_) => ("profile.disclosure-condition", "profile"),
        P::FieldDisclosureCondition { .. } => ("field.disclosure-condition", "field"),
        P::UnknownField { .. } => ("field.unknown", "field"),
        P::FieldNotReadable(_) => ("field.not-readable", "field"),
        P::EncryptedField(_) => ("field.encrypted", "field"),
        P::NotAUniqueKey | P::OptionalSelectorField(_) => ("field.not-unique-key", "field"),
    };
    tool_diagnostic(
        diagnostic(&format!("{PREFIX}.{code}"), path, &error.to_string()),
        DiagnosticArtifact::DataOperation,
        SuggestedAction::CorrectDataBinding,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_breg::data::StatusExtractMember;

    fn settings() -> TokenSettings<'static> {
        TokenSettings {
            access_token_file: None,
            token_endpoint: None,
            client_id: None,
            issuer: None,
            resource: None,
            scopes: &[],
            client_key_file: None,
        }
    }

    #[test]
    fn a_missing_token_form_names_every_missing_setting_at_once() {
        assert_eq!(
            missing_token_settings(&settings()),
            Some(PRIVATE_KEY_JWT_FLAGS.to_vec())
        );
        let partial = TokenSettings {
            client_id: Some("status-extract"),
            issuer: Some("https://issuer.example.test"),
            ..settings()
        };
        assert_eq!(
            missing_token_settings(&partial),
            Some(vec!["--token-endpoint", "--resource", "--client-key-file"])
        );
        let file = TokenSettings {
            access_token_file: Some(Path::new("/token")),
            ..settings()
        };
        assert_eq!(missing_token_settings(&file), None);
    }

    #[test]
    fn field_names_are_nonempty_and_free_of_control_characters() {
        assert!(valid_field_name("nationalId"));
        assert!(valid_field_name("national-id"));
        assert!(!valid_field_name(""));
        assert!(!valid_field_name("national\nId"));
        assert!(!valid_field_name("national\u{7f}Id"));
    }

    #[test]
    fn the_mapping_is_a_handle_and_the_publisher_an_absolute_uri() {
        assert!(valid_handle("credential-status.v1", MAXIMUM_MAPPING_BYTES));
        assert!(!valid_handle("Credential", MAXIMUM_MAPPING_BYTES));
        assert!(!valid_handle("", MAXIMUM_MAPPING_BYTES));
        assert!(!valid_handle(&"a".repeat(129), MAXIMUM_MAPPING_BYTES));
        assert!(valid_publisher("https://registry.example.test/source"));
        assert!(valid_publisher("urn:example:registry"));
        assert!(!valid_publisher("registry.example.test/source"));
        assert!(!valid_publisher("/source"));
        assert!(!valid_publisher("https://registry.example.test/a b"));
    }

    #[test]
    fn every_argument_problem_is_reported_in_one_refusal() {
        let request = StatusExtractRequest {
            package: Path::new("/package"),
            breg_url: "http://127.0.0.1:1",
            token: settings(),
            entity: "entry",
            profile: "status-extract",
            fields: &["code".to_owned(), String::new()],
            status_field: "state\u{0}",
            publisher: "relative",
            mapping: "Mapping",
            output: Path::new("/extract.jsonl"),
        };
        let errors = check_arguments(&request).unwrap_err();
        let kinds = errors
            .iter()
            .map(|error| format!("{error:?}"))
            .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            [
                "FieldName { flag: \"--field\" }",
                "FieldName { flag: \"--status-field\" }",
                "Mapping",
                "Publisher",
                "TokenSettingsMissing([\"--token-endpoint\", \"--client-id\", \"--issuer\", \"--resource\", \"--client-key-file\"])",
            ]
        );
        let report = refusal(errors);
        let Refusal::Tool(report) = report else {
            panic!("an argument refusal is the command's own report");
        };
        let codes = report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            codes,
            [
                "data.status-extract.field.invalid",
                "data.status-extract.field.invalid",
                "data.status-extract.mapping.invalid",
                "data.status-extract.publisher.invalid",
                "data.status-extract.token-settings.missing",
            ]
        );
        assert!(report.diagnostics[4]
            .message
            .contains("--token-endpoint, --client-id, --issuer, --resource, --client-key-file"));
    }

    fn run_page(refusals: u32, status: u16) -> (Result<u32, StatusExtractError>, u32) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut client = 0u32;
        let mut fresh_clients = 0;
        let result = runtime.block_on(with_one_reauthentication(
            &mut client,
            || {
                fresh_clients += 1;
                Ok(fresh_clients)
            },
            async |generation: &u32| {
                if *generation < refusals {
                    Err(BaseRegistryClientError::GatewayAnswer { status })
                } else {
                    Ok(*generation)
                }
            },
        ));
        (result, fresh_clients)
    }

    #[test]
    fn a_page_refused_as_unauthenticated_gets_one_fresh_credential() {
        let (result, fresh) = run_page(0, 401);
        assert_eq!((result.unwrap(), fresh), (0, 0));

        let (result, fresh) = run_page(1, 401);
        assert_eq!(
            (result.unwrap(), fresh),
            (1, 1),
            "the page is sent again with the fresh client"
        );

        let (result, fresh) = run_page(2, 401);
        assert!(matches!(result, Err(StatusExtractError::Authentication)));
        assert_eq!(fresh, 1, "a page gets at most one fresh credential");

        let (result, fresh) = run_page(1, 503);
        assert!(matches!(
            result,
            Err(StatusExtractError::Refused {
                status: 503,
                code: None
            })
        ));
        assert_eq!(
            fresh, 0,
            "only an authentication refusal renews the credential"
        );
    }

    fn parse(extra: &[&str]) -> Result<crate::Cli, clap::Error> {
        use clap::Parser as _;
        let mut arguments = vec![
            "bregctl",
            "data",
            "status-extract",
            "--package",
            "/package",
            "--breg-url",
            "http://127.0.0.1:1",
            "--record-type",
            "entry",
            "--profile",
            "status-extract",
            "--publisher",
            "https://registry.example.test",
            "--mapping",
            "entry-status",
            "--output",
            "/extract.jsonl",
        ];
        arguments.extend_from_slice(extra);
        crate::Cli::try_parse_from(arguments)
    }

    #[test]
    fn the_two_token_forms_are_exclusive_and_status_is_given_once() {
        let selector = ["--field", "code", "--status-field", "state"];
        assert!(
            parse(&selector).is_ok(),
            "the token form is checked after parsing"
        );
        for jwt_flag in [
            ["--token-endpoint", "https://issuer.example.test/token"],
            ["--client-id", "status-extract"],
            ["--issuer", "https://issuer.example.test"],
            ["--resource", "https://breg.example.test"],
            ["--scope", "status:extract"],
            ["--client-key-file", "/key.jwk"],
        ] {
            let mut arguments = selector.to_vec();
            arguments.extend(["--access-token-file", "/token"]);
            arguments.extend(jwt_flag);
            assert_eq!(
                parse(&arguments).unwrap_err().kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{jwt_flag:?}"
            );
        }
        let mut twice = selector.to_vec();
        twice.extend(["--status-field", "other"]);
        assert_eq!(
            parse(&twice).unwrap_err().kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
        assert_eq!(
            parse(&["--status-field", "state"]).unwrap_err().kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
    }

    const ENTITY: &str = "entry";
    const PROFILE: &str = "status-extract";

    /// A Record type keyed by `code`, read whole through its snapshot route.
    /// `record_state` has the API name `recordState`, so it tells a field id
    /// from an API name.
    fn project() -> Value {
        serde_json::json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "status-extract", "version": "1", "defaultLanguage": "en",
                        "canonicalBaseIri": "https://status-extract.example.test"},
            "datasets": {"entries": {}},
            "recordTypes": {ENTITY: {
                "primaryDataset": "entries",
                "route": "entries",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    {"id": "code", "type": "string", "maximumLength": 32, "required": true,
                     "classification": "internal"},
                    {"id": "region", "type": "string", "maximumLength": 32,
                     "classification": "internal"},
                    {"id": "state", "type": "string", "maximumLength": 32,
                     "classification": "internal"},
                    {"id": "protected", "type": "boolean", "classification": "internal"},
                    {"id": "record_state", "type": "string", "maximumLength": 32,
                     "classification": "internal"}
                ],
                "constraints": [{"type": "unique", "id": "code-key", "fields": ["code"]}]
            }},
            "accessProfiles": {PROFILE: {
                "principalClaim": "sub",
                "actorKind": "service",
                "requiredScopes": ["registry:status-extract"],
                "permissions": {"records": [{
                    "recordType": ENTITY,
                    "operations": ["list", "snapshot"],
                    "readableFields": ["code", "region", "state", "protected", "record_state"],
                    "allowDataExport": true,
                    "rowBoundaries": "unrestricted"
                }]}
            }, "officer": {
                "principalClaim": "sub",
                "requiredScopes": ["registry:officer"],
                "permissions": {"records": [{
                    "recordType": ENTITY,
                    "operations": ["get"],
                    "readableFields": ["code", "region", "state", "protected"],
                    "rowBoundaries": "unrestricted"
                }]}
            }}
        })
    }

    fn permission(project: &mut Value) -> &mut Value {
        &mut project["accessProfiles"][PROFILE]["permissions"]["records"][0]
    }

    fn compile(project: &Value) -> registry_breg::CompiledRegistry {
        let parsed =
            registry_breg::contract::parse_project_json(&serde_json::to_vec(project).unwrap())
                .unwrap();
        registry_breg::compiler::compile_project(
            &parsed,
            &[],
            registry_breg::compiler::CompileProfile::Authoring,
        )
        .unwrap_or_else(|failure| panic!("{:?}", failure.diagnostics()))
    }

    /// The error codes of a project the compiler refuses.
    fn compile_codes(project: &Value) -> Vec<String> {
        let parsed =
            registry_breg::contract::parse_project_json(&serde_json::to_vec(project).unwrap())
                .unwrap();
        registry_breg::compiler::compile_project(
            &parsed,
            &[],
            registry_breg::compiler::CompileProfile::Authoring,
        )
        .expect_err("the compiler refuses the project")
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect()
    }

    fn plan_errors(
        registry: &registry_breg::CompiledRegistry,
        profile: &str,
        entity: &str,
        selectors: &[&str],
        status: &str,
    ) -> Vec<StatusExtractPlanError> {
        StatusExtractPlan::from_compiled(
            registry,
            entity,
            profile,
            selectors.iter().map(|field| (*field).to_owned()).collect(),
            status.to_owned(),
        )
        .expect_err("the plan is refused")
    }

    fn refused(project: &Value, selectors: &[&str]) -> Vec<StatusExtractPlanError> {
        plan_errors(&compile(project), PROFILE, ENTITY, selectors, "state")
    }

    #[test]
    fn a_whole_type_snapshot_profile_keyed_by_a_unique_field_plans() {
        let plan = StatusExtractPlan::from_compiled(
            &compile(&project()),
            ENTITY,
            PROFILE,
            vec!["code".to_owned()],
            "state".to_owned(),
        )
        .unwrap();
        assert_eq!(plan.record_route(), "entries");
        assert_eq!(plan.api_fields().collect::<Vec<_>>(), ["code", "state"]);
        assert!(plan.maximum_page_size() >= 1);
    }

    #[test]
    fn a_profile_without_export_or_snapshot_permission_is_refused() {
        let mut no_export = project();
        permission(&mut no_export)["allowDataExport"] = Value::Bool(false);
        assert_eq!(
            refused(&no_export, &["code"]),
            [StatusExtractPlanError::ExportNotAllowed]
        );

        let mut list_only = project();
        permission(&mut list_only)["operations"] = serde_json::json!(["list"]);
        assert_eq!(
            refused(&list_only, &["code"]),
            [StatusExtractPlanError::SnapshotNotGranted]
        );
    }

    #[test]
    fn a_profile_that_reads_only_some_records_is_refused() {
        let mut bounded = project();
        permission(&mut bounded)["rowBoundaries"] =
            serde_json::json!([{"field": "region", "claim": "regions", "operator": "in"}]);
        assert_eq!(
            refused(&bounded, &["code"]),
            [StatusExtractPlanError::RowBoundaries]
        );

        let mut filtered = project();
        permission(&mut filtered)["filterableFields"] = serde_json::json!(["region"]);
        permission(&mut filtered)["requiredFilters"] = serde_json::json!([{"fields": ["region"]}]);
        // The compiler refuses required filters on an export profile; the
        // plan refuses them again over a compiled model.
        assert!(compile_codes(&filtered)
            .contains(&"breg.access-profile.required-filters-export-unsupported".to_owned()));

        let mut tasked = project();
        let tasked_profile = &mut tasked["accessProfiles"][PROFILE];
        tasked_profile["taskGrant"] =
            serde_json::json!({"sourceIssuer": "https://casework.example"});
        tasked_profile["actorKind"] = Value::from("agent");
        tasked_profile["requesterClients"] = serde_json::json!(["agent-client"]);
        tasked_profile["requiredPurposes"] = serde_json::json!(["record-review"]);
        assert!(refused(&tasked, &["code"]).contains(&StatusExtractPlanError::TaskGrant));

        let mut withheld = project();
        withheld["recordTypes"][ENTITY]["disclosureConditions"] = serde_json::json!({
            "hide-protected": {"when": [{"type": "field-equals", "field": "protected", "value": true}],
                               "withhold": "record", "exemptProfiles": ["officer"]}
        });
        assert_eq!(
            refused(&withheld, &["code"]),
            [StatusExtractPlanError::RecordDisclosureCondition(
                "hide-protected".to_owned()
            )]
        );
        withheld["recordTypes"][ENTITY]["disclosureConditions"]["hide-protected"]
            ["exemptProfiles"] = serde_json::json!(["officer", PROFILE]);
        assert!(
            StatusExtractPlan::from_compiled(
                &compile(&withheld),
                ENTITY,
                PROFILE,
                vec!["code".to_owned()],
                "state".to_owned(),
            )
            .is_ok(),
            "an exempt profile reads every record"
        );
    }

    #[test]
    fn a_withheld_or_unreadable_selector_or_status_field_is_refused() {
        // The compiler already refuses an export profile that is not exempt
        // from a condition withholding one of its readable fields; the plan
        // refuses the same profile again, as a second guard over a compiled
        // model.
        let mut withheld = project();
        withheld["recordTypes"][ENTITY]["disclosureConditions"] = serde_json::json!({
            "hide-state": {"when": [{"type": "field-equals", "field": "protected", "value": true}],
                           "withhold": "fields", "fields": ["state"], "exemptProfiles": ["officer"]}
        });
        assert!(
            compile_codes(&withheld).contains(&"breg.disclosure.withheld-field-exposed".to_owned())
        );

        let mut unreadable = project();
        permission(&mut unreadable)["readableFields"] = serde_json::json!(["code", "region"]);
        assert_eq!(
            refused(&unreadable, &["code"]),
            [StatusExtractPlanError::FieldNotReadable("state".to_owned())]
        );

        assert_eq!(
            refused(&project(), &["recordState"]),
            [StatusExtractPlanError::UnknownField {
                field: "recordState".to_owned(),
                valid: ["code", "region", "state", "protected", "record_state"]
                    .map(str::to_owned)
                    .to_vec(),
            }],
            "an API name is not a field id, and the refusal lists the ids"
        );
    }

    #[test]
    fn an_encrypted_field_is_refused_before_any_read() {
        let mut encrypted = project();
        let record_type = &mut encrypted["recordTypes"][ENTITY];
        record_type["classification"] = Value::from("restricted");
        record_type["fields"].as_array_mut().unwrap().push(
            serde_json::json!({"id": "secret", "type": "string", "maximumLength": 64,
                                     "classification": "restricted", "encrypted": true}),
        );
        for profile in [PROFILE, "officer"] {
            encrypted["accessProfiles"][profile]["permissions"]["records"][0]["readableFields"]
                .as_array_mut()
                .unwrap()
                .push(Value::from("secret"));
        }
        let registry = compile(&encrypted);
        assert_eq!(
            plan_errors(&registry, PROFILE, ENTITY, &["code"], "secret"),
            [StatusExtractPlanError::EncryptedField("secret".to_owned())]
        );
        let Refusal::Tool(report) = refusal(vec![StatusExtractError::Plan(
            StatusExtractPlanError::EncryptedField("secret".to_owned()),
        )]) else {
            panic!("a plan refusal is the command's own report");
        };
        assert_eq!(
            report.diagnostics[0].code,
            "data.status-extract.field.encrypted"
        );
        assert!(report.diagnostics[0].message.contains("secret"));
    }

    /// The project with `region` required, so a selector set naming it is
    /// refused only for not being a declared unique key.
    fn required_region() -> Value {
        let mut project = project();
        project["recordTypes"][ENTITY]["fields"][1]["required"] = Value::Bool(true);
        project
    }

    #[test]
    fn selectors_must_be_exactly_one_declared_unique_key() {
        assert_eq!(
            refused(&required_region(), &["region"]),
            [StatusExtractPlanError::NotAUniqueKey]
        );
        assert_eq!(
            refused(&required_region(), &["code", "region"]),
            [StatusExtractPlanError::NotAUniqueKey]
        );

        let mut conditional = project();
        conditional["recordTypes"][ENTITY]["constraints"] = serde_json::json!([{
            "type": "unique", "id": "code-key", "fields": ["code"],
            "when": [{"type": "field-is-not-null", "field": "region"}]
        }]);
        assert_eq!(
            refused(&conditional, &["code"]),
            [StatusExtractPlanError::NotAUniqueKey],
            "a key that holds only for some records does not key every line"
        );
    }

    #[test]
    fn a_key_with_an_optional_field_is_refused_and_names_it() {
        let mut composite = project();
        composite["recordTypes"][ENTITY]["constraints"] = serde_json::json!([{
            "type": "unique", "id": "code-region-key", "fields": ["code", "region"]
        }]);
        assert_eq!(
            refused(&composite, &["code", "region"]),
            [StatusExtractPlanError::OptionalSelectorField(
                "region".to_owned()
            )],
            "a record without a region would be written with no key"
        );
        let Refusal::Tool(report) = refusal(vec![StatusExtractError::Plan(
            StatusExtractPlanError::OptionalSelectorField("region".to_owned()),
        )]) else {
            panic!("a plan refusal is the command's own report");
        };
        assert_eq!(
            report.diagnostics[0].code,
            "data.status-extract.field.not-unique-key"
        );
        assert!(report.diagnostics[0].message.contains("region"));
    }

    #[test]
    fn a_repeated_field_is_refused() {
        assert_eq!(
            refused(&project(), &["code", "code"]),
            [StatusExtractPlanError::DuplicateField("code".to_owned())]
        );
        assert_eq!(
            plan_errors(&compile(&project()), PROFILE, ENTITY, &["code"], "code"),
            [StatusExtractPlanError::DuplicateField("code".to_owned())],
            "the status field cannot also be a selector field"
        );
    }

    #[test]
    fn an_unknown_record_type_or_profile_is_refused() {
        let registry = compile(&project());
        assert_eq!(
            plan_errors(&registry, PROFILE, "missing", &["code"], "state"),
            [StatusExtractPlanError::UnknownRecordType]
        );
        assert_eq!(
            plan_errors(&registry, "missing", ENTITY, &["code"], "state"),
            [StatusExtractPlanError::UnknownProfile]
        );
    }

    fn fixture(relative: &str) -> registry_breg::CompiledRegistry {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg")
            .join(relative);
        crate::compile_with_source(&path, crate::ProfileArg::Authoring, "test")
            .unwrap_or_else(|_| panic!("{relative} compiles"))
            .0
    }

    #[test]
    fn a_consent_or_membership_gated_profile_is_refused() {
        let consent = fixture("fixtures/consent-person-registry");
        assert!(plan_errors(
            &consent,
            "food-targeting",
            "person",
            &["person-code"],
            "district"
        )
        .contains(&StatusExtractPlanError::ConsentRequirement));

        let membership = fixture("fixtures/organization-membership-access");
        assert!(
            plan_errors(&membership, "member", "facility", &["label"], "label")
                .contains(&StatusExtractPlanError::MembershipBoundaries)
        );
    }

    #[test]
    fn plan_refusals_name_the_profile_or_binding_part() {
        let Refusal::Tool(report) = refusal(
            refused(&required_region(), &["region"])
                .into_iter()
                .chain([StatusExtractPlanError::ExportNotAllowed])
                .map(StatusExtractError::Plan)
                .collect(),
        ) else {
            panic!("a plan refusal is the command's own report");
        };
        let named = report
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            named,
            [
                ("data.status-extract.field.not-unique-key", "field"),
                ("data.status-extract.profile.export-not-allowed", "profile"),
            ]
        );
        assert!(report.diagnostics[1].message.contains("allowDataExport"));
    }

    /// Keyed by `code`, with `record_state` (API name `recordState`) as the
    /// status field.
    fn keyed_plan() -> StatusExtractPlan {
        StatusExtractPlan::from_compiled(
            &compile(&project()),
            ENTITY,
            PROFILE,
            vec!["code".to_owned()],
            "record_state".to_owned(),
        )
        .unwrap()
    }

    fn record(data: Value) -> RegistryRecord {
        RegistryRecord {
            record_id: "00000000-0000-4000-8000-000000000001".to_owned(),
            revision_id: "7".to_owned(),
            domain_data: serde_json::from_value(data).unwrap(),
            extensions: Default::default(),
        }
    }

    #[test]
    fn a_plan_reads_api_names_and_writes_field_ids() {
        let plan = keyed_plan();
        assert_eq!(
            plan.api_fields().collect::<Vec<_>>(),
            ["code", "recordState"]
        );
        assert_eq!(
            plan.members()
                .map(StatusExtractMember::projection_name)
                .collect::<Vec<_>>(),
            ["code", "record_state"]
        );
    }

    #[test]
    fn a_record_line_holds_exactly_the_named_fields_under_their_field_ids() {
        let line = record_line(
            &keyed_plan(),
            &record(serde_json::json!({"code": "A-1", "recordState": "valid", "region": "north"})),
        )
        .unwrap();
        assert_eq!(
            line,
            b"{\"kind\":\"record\",\"revision\":7,\"projection\":{\"code\":\"A-1\",\"record_state\":\"valid\"}}\n",
            "keyed by field id, with no other member even when the API serves more"
        );
    }

    #[test]
    fn a_null_selector_or_status_is_written_as_null() {
        let line = record_line(
            &keyed_plan(),
            &record(serde_json::json!({"code": null, "recordState": null})),
        )
        .unwrap();
        assert_eq!(
            line,
            b"{\"kind\":\"record\",\"revision\":7,\"projection\":{\"code\":null,\"record_state\":null}}\n"
        );
    }

    #[test]
    fn a_record_answer_without_a_planned_field_is_refused_by_field_id() {
        for data in [
            serde_json::json!({"code": "A-1"}),
            serde_json::json!({"code": "A-1", "record_state": "valid"}),
        ] {
            assert!(matches!(
                record_line(&keyed_plan(), &record(data)),
                Err(StatusExtractError::FieldAbsent { field }) if field == "record_state"
            ));
        }
    }

    const SELECTOR_CANARY: &str = "SELECTOR-VALUE-MUST-NOT-LEAK";
    const STATUS_CANARY: &str = "STATUS-VALUE-MUST-NOT-LEAK";

    #[test]
    fn refusals_and_reports_carry_no_record_value() {
        let plan = keyed_plan();
        let mut errors = Vec::new();
        for data in [
            serde_json::json!({"code": SELECTOR_CANARY}),
            serde_json::json!({"recordState": STATUS_CANARY}),
        ] {
            errors.push(record_line(&plan, &record(data)).unwrap_err());
        }
        let mut revision =
            record(serde_json::json!({"code": SELECTOR_CANARY, "recordState": STATUS_CANARY}));
        revision.revision_id = SELECTOR_CANARY.to_owned();
        errors.push(record_line(&plan, &revision).unwrap_err());
        let Refusal::Tool(report) = refusal(errors) else {
            panic!("a run refusal is the command's own report");
        };
        let rendered = serde_json::to_string(&report).unwrap();
        assert!(!rendered.contains(SELECTOR_CANARY) && !rendered.contains(STATUS_CANARY));

        let success = StatusExtractSuccessReport {
            ok: true,
            command: COMMAND,
            package_revision: "sha256:package".to_owned(),
            registry_revision: "sha256:registry".to_owned(),
            entity_id: ENTITY.to_owned(),
            profile_id: PROFILE.to_owned(),
            extract_id: "20261218T000000Z-0000000000000000".to_owned(),
            mapping: "entry-status".to_owned(),
            publisher: "https://registry.example.test".to_owned(),
            published_at: "2026-12-18T00:00:00Z".to_owned(),
            media_type: STATUS_EXTRACT_MEDIA_TYPE,
            record_count: 1,
            byte_length: 1,
            sha256: "0".repeat(64),
        };
        assert_eq!(
            serde_json::to_value(&success)
                .unwrap()
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            [
                "byteLength",
                "command",
                "extractId",
                "mapping",
                "mediaType",
                "ok",
                "packageRevision",
                "profileId",
                "publishedAt",
                "publisher",
                "recordCount",
                "recordType",
                "registryRevision",
                "sha256"
            ],
            "the report names the file and never a value from it"
        );
        let mut json = Vec::new();
        let mut text = Vec::new();
        let mut stderr = Vec::new();
        let _ = write_success(&success, OutputFormat::Json, &mut json, &mut stderr);
        let _ = write_success(&success, OutputFormat::Human, &mut text, &mut stderr);
        let report: Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(report["registryRevision"], "sha256:registry");
        assert!(String::from_utf8(text)
            .unwrap()
            .contains("registry revision"));
        assert!(stderr.is_empty());
    }

    fn diagnostic_of(error: StatusExtractError) -> crate::ToolDiagnostic {
        let mut diagnostics = diagnostics(error);
        assert_eq!(diagnostics.len(), 1);
        diagnostics.remove(0)
    }

    #[test]
    fn interruptions_and_unavailable_answers_are_operational() {
        for error in [
            StatusExtractError::Interrupted,
            StatusExtractError::Data(DataLifecycleError::Transport),
            StatusExtractError::SnapshotUnavailable,
            StatusExtractError::DirectorySync { removed: true },
            StatusExtractError::Refused {
                status: 503,
                code: None,
            },
        ] {
            let diagnostic = diagnostic_of(error);
            assert!(
                crate::tool_diagnostic_is_operational(&diagnostic),
                "{} exits 3",
                diagnostic.code
            );
        }
        for error in [
            StatusExtractError::Authentication,
            StatusExtractError::OutputExists,
            StatusExtractError::Response,
        ] {
            let diagnostic = diagnostic_of(error);
            assert!(
                !crate::tool_diagnostic_is_operational(&diagnostic),
                "{} is a refusal",
                diagnostic.code
            );
        }
    }

    #[test]
    fn an_unavailable_snapshot_names_no_cause_it_cannot_know() {
        let diagnostic = diagnostic_of(StatusExtractError::SnapshotUnavailable);
        assert_eq!(diagnostic.code, "data.status-extract.snapshot.unavailable");
        let rendered = serde_json::to_string(&diagnostic).unwrap();
        assert!(!rendered.contains("rebaseline") && !rendered.contains("erase"));
    }

    #[test]
    fn the_served_revision_is_read_from_the_registry_document() {
        assert_eq!(
            served_revision_from(br#"{"id":"r","revision":"sha256:abc","recordTypes":[]}"#)
                .unwrap(),
            "sha256:abc"
        );
        for document in [
            &b"{}"[..],
            br#"{"revision":""}"#,
            br#"{"revision":1}"#,
            b"not json",
        ] {
            assert!(matches!(
                served_revision_from(document),
                Err(StatusExtractError::Response)
            ));
        }
    }

    #[test]
    fn a_package_mismatch_names_both_sources_and_both_revisions() {
        let diagnostic = diagnostic_of(StatusExtractError::PackageMismatch {
            package: "sha256:local".to_owned(),
            served: "sha256:served".to_owned(),
        });
        assert_eq!(diagnostic.code, "data.status-extract.package-mismatch");
        assert!(!crate::tool_diagnostic_is_operational(&diagnostic));
        for part in ["--package", "--breg-url", "sha256:local", "sha256:served"] {
            assert!(diagnostic.message.contains(part), "{part}");
        }
    }

    fn header() -> ExtractHeader<'static> {
        ExtractHeader {
            kind: "header",
            schema: STATUS_EXTRACT_SCHEMA,
            extract_id: "20261218T000000Z-0000000000000000",
            publisher: "https://registry.example.test",
            mapping: "entry-status",
            published_at: "2026-12-18T00:00:00Z",
        }
    }

    fn entries(directory: &Path) -> Vec<String> {
        std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[test]
    fn a_published_extract_whose_directory_cannot_be_synced_is_removed() {
        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("extract.jsonl");
        let mut writer =
            ExtractWriter::create(resolve_write_destination(&output).unwrap(), &header()).unwrap();
        writer
            .record(b"{\"kind\":\"record\",\"revision\":1,\"projection\":{}}\n")
            .unwrap();
        let synced = std::cell::Cell::new(false);
        let error = writer
            .finish_with(|_| {
                synced.set(true);
                Err(DataLifecycleError::Output)
            })
            .unwrap_err();
        assert!(synced.get(), "the sync runs after the link");
        assert!(matches!(
            error,
            StatusExtractError::DirectorySync { removed: true }
        ));
        assert!(!output.exists());
        assert!(entries(scratch.path()).is_empty(), "no temporary remains");
    }

    #[test]
    fn a_finished_extract_is_owner_only_and_matches_its_digest() {
        use std::os::unix::fs::PermissionsExt as _;

        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("extract.jsonl");
        let mut writer =
            ExtractWriter::create(resolve_write_destination(&output).unwrap(), &header()).unwrap();
        writer
            .record(b"{\"kind\":\"record\",\"revision\":1,\"projection\":{}}\n")
            .unwrap();
        let written = writer.finish_with(|_| Ok(())).unwrap();
        let bytes = std::fs::read(&output).unwrap();
        assert_eq!(written.record_count, 1);
        assert_eq!(written.byte_length, bytes.len() as u64);
        assert_eq!(
            written.sha256,
            Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        assert!(bytes.ends_with(b"{\"kind\":\"trailer\",\"recordCount\":1}\n"));
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(entries(scratch.path()), ["extract.jsonl"]);
    }

    #[test]
    fn a_dropped_writer_removes_its_temporary() {
        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("extract.jsonl");
        let writer =
            ExtractWriter::create(resolve_write_destination(&output).unwrap(), &header()).unwrap();
        assert_eq!(entries(scratch.path()).len(), 1);
        drop(writer);
        assert!(entries(scratch.path()).is_empty());
    }

    #[test]
    fn a_shared_access_token_file_is_refused_before_any_request() {
        use std::os::unix::fs::PermissionsExt as _;

        let scratch = tempfile::tempdir().unwrap();
        let token = scratch.path().join("token");
        std::fs::write(&token, b"synthetic-token").unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();
        let settings = TokenSettings {
            access_token_file: Some(token.as_path()),
            ..settings()
        };
        assert!(matches!(
            Credentials::resolve(&settings, PeerPolicy::AcceptDevelopmentPeer),
            Err(StatusExtractError::AccessTokenFile)
        ));
        assert_eq!(
            diagnostic_of(StatusExtractError::AccessTokenFile).code,
            "data.status-extract.access-token-file.refused"
        );
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Credentials::resolve(&settings, PeerPolicy::AcceptDevelopmentPeer).is_ok());
    }

    #[test]
    fn revisions_are_positive_decimal_integers() {
        assert_eq!(parse_revision("1").unwrap(), 1);
        assert_eq!(parse_revision("9223372036854775807").unwrap(), i64::MAX);
        for value in ["0", "-1", "+1", "", "1.0", "9223372036854775808", " 1"] {
            assert!(parse_revision(value).is_err(), "{value}");
        }
    }

    #[test]
    fn the_extract_id_fits_the_header_grammar() {
        let published_at = published_at();
        assert!(published_at.ends_with('Z'));
        assert!(!published_at.contains('.'));
        let id = extract_id(&published_at).unwrap();
        assert!(!id.is_empty() && id.len() <= 128);
        assert!(id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')));
        assert_ne!(id, extract_id(&published_at).unwrap());
    }
}
