// SPDX-License-Identifier: Apache-2.0
//! Coordinator authoring, activation and authenticated operation.
use crate::{
    definition::Definition,
    deployment, http,
    problem::ProblemCode,
    project,
    reason::{validate_reason, CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    runtime::RuntimeConfig,
    scenarios, CoordinatorError, Result,
};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use registry_platform_config::{declared_with_production_alias, DeclaredPosture};
use registry_platform_httputil::{validate_response_headers, PeerPolicy, ResponseHeaderError};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

mod selected_binary;
pub const CTL_REPORT_API_VERSION: &str =
    "id.registrystack.org/formats/coordinator/ctl-report/v1alpha1";
pub const CTL_REPORT_KIND: &str = "CoordinatorCtlReport";
const RETAIN_PREVIEW_NOTICE: &str = "Preview only. Nothing was erased. Pass --apply to erase.";
const RETAIN_PREVIEW_UNSUPPORTED_MESSAGE: &str =
    "the Coordinator service refused the retention preview request";
const RETAIN_PREVIEW_UNSUPPORTED_ADVICE: &str =
    "This Coordinator does not support a retention preview. Nothing was erased. Upgrade the server, or pass --apply to erase.";
#[derive(Parser)]
#[command(
    name = "coordinatorctl",
    about = "Author, package, activate and operate Registry Coordinator",
    version = registry_platform_buildinfo::DISPLAY_VERSION
)]
struct Cli {
    #[arg(long, global = true, value_enum, default_value_t = Format::Human)]
    /// Output format for local reports and authenticated API responses: readable text, or one JSON report.
    format: Format,
    #[arg(long, global = true, value_name = "FILE")]
    /// Runtime configuration file.
    runtime_config: Option<PathBuf>,
    #[arg(
        long,
        global = true,
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    #[command(subcommand)]
    command: Command,
}
/// The authenticated service a command calls; offline commands take neither.
#[derive(Args)]
struct Service {
    /// Authenticated Coordinator service origin, HTTPS or explicit loopback HTTP.
    #[arg(long)]
    url: Option<url::Url>,
    /// Regular file containing a current access token; symlinks and special files are refused. A relative path is read from the current directory. Token values are never printed.
    #[arg(long, value_name = "FILE")]
    token_file: Option<PathBuf>,
}
#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Human,
    Json,
}
#[derive(Clone, Copy, ValueEnum)]
enum SdkLanguage {
    Typescript,
    Python,
}
#[derive(Clone, Copy, ValueEnum)]
enum ListState {
    Running,
    Finished,
    Failed,
    Cancelled,
    CancelledAfterEffect,
    Expired,
    Attention,
    CancelRequested,
}
impl ListState {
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
#[derive(Clone, Copy, ValueEnum)]
enum ListTurn {
    Party,
    Official,
    Nobody,
}
impl ListTurn {
    fn as_str(self) -> &'static str {
        match self {
            Self::Party => "party",
            Self::Official => "official",
            Self::Nobody => "nobody",
        }
    }
}
/// What `explain` describes without a project.
#[derive(Subcommand)]
enum ExplainTopic {
    /// List the helpers a pure Transform may call, with the interpreter ABI and limits.
    Transforms,
}
mod identity_facts;

#[derive(Subcommand)]
enum GenerateTopic {
    /// Describe the clients and access profiles of one configured issuer.
    IdentityFacts {
        /// Output file to create.
        #[arg(long, value_name = "FILE")]
        output: PathBuf,
        /// Issuer entry to describe. Required when several entries are configured.
        #[arg(long, value_name = "ID")]
        issuer: Option<String>,
    },
}

#[derive(Subcommand)]
enum Command {
    #[command(name = registry_rstack_dev::COMMAND, hide = true)]
    RstackDev(registry_rstack_dev::Args),
    /// Send one raw HTTP request using a saved Coordinator connection.
    Api(Box<registry_cli_api::ApiArgs>),
    /// Manage named Coordinator API connections.
    Connection {
        #[command(subcommand)]
        command: registry_cli_api::ConnectionCommand,
    },
    /// Run the production Coordinator service with the selected runtime.
    ///
    /// Supply `--runtime-config <FILE>` for the deployment. Omit `--format` to use the service output stream.
    Serve {
        /// Coordinator runtime executable for an unmanaged installation.
        #[arg(long, hide = true, env = "COORDINATOR_BIN", value_name = "BINARY")]
        coordinator_bin: Option<PathBuf>,
    },
    /// Create a reviewed starter with a development plan in a new or empty directory.
    Init {
        #[arg(value_name = "DIRECTORY")]
        /// New or empty project directory; a directory with content is refused.
        directory: PathBuf,
        #[arg(long)]
        /// Project id written into workflow.yaml; defaults to the directory name.
        id: Option<String>,
    },
    /// Generate an artifact from the runtime configuration.
    Generate {
        #[command(subcommand)]
        topic: GenerateTopic,
    },
    /// Validate the workflow, Transforms and root YAML companions offline.
    ///
    /// Supply `PROJECT`, `--runtime-config`, or both. `--explain` requires `PROJECT`.
    Check {
        #[arg(value_name = "PROJECT")]
        /// Directory containing workflow.yaml and its declared code and contract assets.
        project: Option<PathBuf>,
        #[arg(long, requires = "project")]
        /// Include reviewed call semantics, recovery and execution bounds.
        explain: bool,
        #[arg(long)]
        /// Refuse warnings, including checks deferred until environment values are supplied.
        /// Development posture listings do not count.
        deny_warnings: bool,
        #[arg(long)]
        /// Substitute runtime environment expressions; secret values are never resolved.
        environment: bool,
        #[arg(long)]
        /// Check under the production posture.
        production: bool,
    },
    /// Explain a checked graph, mappings and execution bounds offline, or the helpers Transforms may call.
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Explain {
        #[arg(required = true, value_name = "PROJECT")]
        /// Directory containing workflow.yaml and its declared code and contract assets.
        project: Option<PathBuf>,
        #[command(subcommand)]
        topic: Option<ExplainTopic>,
    },
    /// Export revision-pinned typed clients from the compiled workflow contract.
    Types {
        #[arg(value_name = "PROJECT")]
        /// Directory containing workflow.yaml and its declared code and contract assets.
        project: PathBuf,
        #[arg(long, value_enum)]
        /// Language for the generated input/outcome types and revision-pinned client.
        language: SdkLanguage,
        #[arg(long)]
        /// File to write with the generated typed client source.
        output: PathBuf,
    },
    /// Discover a permitted workflow's active revision and input/outcome contract.
    Workflow {
        #[arg(long)]
        /// Allowed workflow identifier whose active contract should be returned.
        workflow: String,
        #[command(flatten)]
        service: Service,
    },
    /// Run deterministic fixtures with a virtual clock and fake products offline.
    Test {
        #[arg(value_name = "PROJECT")]
        /// Directory containing workflow.yaml and its declared code and contract assets.
        project: PathBuf,
        #[arg(long)]
        /// Fixture directory or YAML file; defaults to fixtures/ in the project.
        fixtures: Option<PathBuf>,
    },
    /// Build a new immutable package; existing output is never overwritten.
    Package {
        #[arg(value_name = "PROJECT")]
        /// Directory containing workflow.yaml and its declared code and contract assets.
        project: PathBuf,
        #[arg(long)]
        /// New package directory; existing content is refused.
        output: PathBuf,
    },
    /// Inspect activation, schema and each workflow's package change using runtime credentials, without migrating.
    Plan {
        #[arg(long = "remove-workflow", value_name = "WORKFLOW")]
        /// Active workflow to retire because its package is no longer listed; repeat for each workflow.
        remove_workflow: Vec<String>,
    },
    /// Create the database, the migration and runtime roles, and the grants `apply` expects, as a PostgreSQL administrator.
    ///
    /// Supply `--runtime-config <FILE>` before or after `provision`.
    #[command(mut_arg("runtime_config", |argument| argument.required(false)))]
    Provision(registry_platform_provision::cli::ProvisionArgs),
    /// Apply every listed workflow's package and least-privileged runtime grants using migration credentials.
    Apply {
        #[arg(long, conflicts_with = "remove_workflow")]
        /// Refuse if the database already has an activation, including one committed after planning.
        initial_only: bool,
        #[arg(long = "remove-workflow", value_name = "WORKFLOW")]
        /// Active workflow to retire because its package is no longer listed; refused while it has runs that are not terminal.
        remove_workflow: Vec<String>,
    },
    /// Inspect deployed workflow packages and schema using runtime credentials.
    DeploymentStatus,
    /// Generate the authenticated service OpenAPI document offline.
    Openapi,
    /// Start one allowed workflow with caller ownership and an idempotency key.
    Start {
        #[arg(long)]
        /// Allowed workflow identifier from the activated workflow package.
        workflow: String,
        #[arg(long)]
        /// Computed revision obtained from types export or workflow discovery.
        workflow_revision: String,
        #[arg(long)]
        /// JSON input file validated against the workflow input schema.
        input: PathBuf,
        #[arg(long)]
        /// UTF-8 file containing the idempotency key for this logical operation.
        key_file: PathBuf,
        #[command(flatten)]
        service: Service,
    },
    /// Read caller-owned or explicitly operator-authorized run progress.
    Status {
        #[arg(long)]
        /// Durable run UUID returned by admission.
        run: Uuid,
        #[command(flatten)]
        service: Service,
    },
    /// List the runs the current access profile permits, newest admission first.
    List {
        #[arg(long,default_value_t=20,value_parser=clap::value_parser!(u32).range(1..=100))]
        /// Number of most recent runs to return, from 1 through 100.
        limit: u32,
        #[arg(long, value_parser = bounded_list_cursor)]
        /// Opaque continuation returned as nextCursor by the preceding page.
        cursor: Option<String>,
        #[arg(long, value_enum)]
        /// Return only runs in this effective state.
        state: Option<ListState>,
        #[arg(long)]
        /// True returns attention or failed runs; false excludes both.
        attention: Option<bool>,
        #[arg(long)]
        /// Return only runs waiting on this Base Registry Engine (BReg) Proposal.
        proposal: Option<Uuid>,
        #[arg(long, value_enum)]
        /// Return only runs whose Proposal wait last read this turn.
        turn: Option<ListTurn>,
        #[arg(long, value_parser = list_outcome)]
        /// Return only runs that finished with this workflow outcome, matched exactly.
        outcome: Option<String>,
        #[command(flatten)]
        service: Service,
    },
    /// Inspect bounded durable step metadata without input or command payloads.
    Inspect {
        #[arg(long)]
        /// Durable run UUID returned by admission.
        run: Uuid,
        #[command(flatten)]
        service: Service,
    },
    /// Retry only the original stored command identity under its recovery contract.
    RetrySame {
        #[arg(long)]
        /// Durable run UUID returned by admission.
        run: Uuid,
        #[arg(long, value_enum)]
        /// Closed operator reason code recorded in the audit journal in clear.
        reason_code: CoordinatorReasonCode,
        #[arg(long)]
        /// External change or incident identifier, such as INC-1482; required with --reason-code other.
        operator_reference: Option<OperatorReference>,
        #[command(flatten)]
        service: Service,
    },
    /// Prevent future dispatch where possible and preserve unresolved effects.
    Cancel {
        #[arg(long)]
        /// Durable run UUID returned by admission.
        run: Uuid,
        #[arg(long, value_enum)]
        /// Closed operator reason code recorded in the audit journal in clear.
        reason_code: CoordinatorReasonCode,
        #[arg(long)]
        /// External change or incident identifier, such as INC-1482; required with --reason-code other.
        operator_reference: Option<OperatorReference>,
        #[command(flatten)]
        service: Service,
    },
    /// Observe the receiving product using the original command key and owner.
    Reconcile {
        #[arg(long)]
        /// Durable run UUID returned by admission.
        run: Uuid,
        #[arg(long, value_enum)]
        /// Closed operator reason code recorded in the audit journal in clear.
        reason_code: CoordinatorReasonCode,
        #[arg(long)]
        /// External change or incident identifier, such as INC-1482; required with --reason-code other.
        operator_reference: Option<OperatorReference>,
        #[command(flatten)]
        service: Service,
    },
    /// Read a waiting step's product now instead of at its next scheduled time.
    CheckNow {
        #[arg(long)]
        /// Durable run UUID returned by admission.
        run: Uuid,
        #[arg(long)]
        /// Name of the waiting step, as inspect lists it.
        step: String,
        #[command(flatten)]
        service: Service,
    },
    /// Bounded operator diagnostics through authenticated HTTP.
    Doctor {
        #[command(flatten)]
        service: Service,
    },
    /// Stop dispatch before a restore or recovery investigation.
    RestoreHold {
        #[arg(long, value_enum)]
        /// Closed operator reason code recorded in the audit journal in clear.
        reason_code: CoordinatorReasonCode,
        #[arg(long)]
        /// External change or incident identifier, such as INC-1482; required with --reason-code other.
        operator_reference: Option<OperatorReference>,
        #[command(flatten)]
        service: Service,
    },
    /// Release hold only after external fencing and authoritative reconciliation.
    ReleaseRestoreHold {
        #[arg(long, value_enum)]
        /// Closed operator reason code recorded in the audit journal in clear.
        reason_code: CoordinatorReasonCode,
        #[arg(long)]
        /// External change or incident identifier pointing to fencing and reconciliation evidence, such as INC-1482.
        operator_reference: OperatorReference,
        #[command(flatten)]
        service: Service,
    },
    /// Release restored ingress only with complete retained admission evidence and fencing.
    ReleaseAdmissionHold {
        #[arg(long, value_enum)]
        /// Closed operator reason code recorded in the audit journal in clear.
        reason_code: CoordinatorReasonCode,
        #[arg(long)]
        /// External change or incident identifier pointing to retained recovery evidence, such as INC-1482.
        operator_reference: OperatorReference,
        #[arg(long)]
        /// Attest complete authoritative spent-admission history.
        admission_history_complete: bool,
        #[arg(long)]
        /// Attest that every prior service and worker has been externally fenced.
        prior_deployment_fenced: bool,
        #[command(flatten)]
        service: Service,
    },
    /// Attest complete execution history and external fencing while recovery hold remains.
    CompleteExecutionRecovery {
        #[arg(long, value_enum)]
        /// Closed operator reason code recorded in the audit journal in clear.
        reason_code: CoordinatorReasonCode,
        #[arg(long)]
        /// External change or incident identifier pointing to retained recovery evidence, such as INC-1482.
        operator_reference: OperatorReference,
        #[arg(long)]
        /// Attest complete authoritative execution history for restored work.
        execution_history_complete: bool,
        #[arg(long)]
        /// Attest that every prior service and worker has been externally fenced.
        prior_deployment_fenced: bool,
        #[command(flatten)]
        service: Service,
    },
    /// Preview eligible terminal payloads to erase, or pass --apply to erase them while preserving spent-key tombstones.
    Retain {
        #[arg(long)]
        /// Select eligible terminal payloads older than this RFC 3339 timestamp.
        before: chrono::DateTime<chrono::Utc>,
        #[arg(long,default_value_t=100,value_parser=clap::value_parser!(u32).range(1..=100))]
        /// Maximum number of records, from 1 through 100.
        limit: u32,
        #[arg(long)]
        /// Erase the eligible terminal payloads instead of previewing the eligible count.
        apply: bool,
        #[command(flatten)]
        service: Service,
    },
}
impl Command {
    fn name(&self) -> &'static str {
        match self {
            Self::Api(_) => "api",
            Self::Connection { .. } => "connection",
            Self::RstackDev(_) => "rstack-dev",
            Self::Serve { .. } => "serve",
            Self::Init { .. } => "init",
            Self::Check { .. } => "check",
            Self::Generate { .. } => "generate identity-facts",
            Self::Explain { .. } => "explain",
            Self::Types { .. } => "types",
            Self::Workflow { .. } => "workflow",
            Self::Test { .. } => "test",
            Self::Package { .. } => "package",
            Self::Plan { .. } => "plan",
            Self::Provision(_) => "provision",
            Self::Apply { .. } => "apply",
            Self::DeploymentStatus => "deployment-status",
            Self::Openapi => "openapi",
            Self::Start { .. } => "start",
            Self::Status { .. } => "status",
            Self::List { .. } => "list",
            Self::Inspect { .. } => "inspect",
            Self::RetrySame { .. } => "retry-same",
            Self::Cancel { .. } => "cancel",
            Self::Reconcile { .. } => "reconcile",
            Self::CheckNow { .. } => "check-now",
            Self::Doctor { .. } => "doctor",
            Self::RestoreHold { .. } => "restore-hold",
            Self::ReleaseRestoreHold { .. } => "release-restore-hold",
            Self::ReleaseAdmissionHold { .. } => "release-admission-hold",
            Self::CompleteExecutionRecovery { .. } => "complete-execution-recovery",
            Self::Retain { .. } => "retain",
        }
    }
}

fn check(
    project: Option<&Path>,
    runtime: Option<&Path>,
    explain: bool,
    deny_warnings: bool,
    environment: bool,
    declared: DeclaredPosture,
    explicit_settings: &mut Option<Vec<registry_cli_report::ExplicitSettingLine>>,
) -> Result<Value> {
    use registry_platform_yaml::{Report, Severity};
    if project.is_none() && runtime.is_none() {
        return Err(CoordinatorError::new(
            "coordinator.command.usage",
            "check requires a project or runtime configuration",
        )
        .suggest("Supply PROJECT, --runtime-config FILE, or both.")
        .with_exit(2));
    }
    let mut report = Report::default();
    let mut exit_code = 1;
    let loaded = project.and_then(|path| match Definition::load_for_check(path) {
        Ok(loaded) => {
            report.extend(loaded.1.warnings());
            Some(loaded)
        }
        Err(error) => {
            exit_code = exit_code.max(error.exit_code);
            report.extend(error.report());
            None
        }
    });
    if let Some(path) = runtime {
        let (findings, runtime_exit, settings) = crate::project_check::check_runtime(
            path,
            loaded.as_ref().map(|(definition, _)| definition),
            environment,
            declared,
        );
        *explicit_settings = settings;
        report.extend(findings);
        exit_code = exit_code.max(runtime_exit);
    }
    if let Some(path) = project {
        let (findings, project_exit) = crate::project_check::check_directory(
            path,
            loaded
                .as_ref()
                .map(|(definition, workflow)| (definition, workflow)),
            runtime,
            environment,
            declared,
        );
        report.extend(findings);
        exit_code = exit_code.max(project_exit);
        registry_platform_config::apply_check_acceptances(path, &mut report);
    }
    if report.has_errors()
        || (deny_warnings && registry_platform_config::has_denied_warnings(report.diagnostics()))
    {
        return Err(CoordinatorError::from_report(report).with_exit(exit_code));
    }
    let mut result = match loaded.map(|(definition, _)| definition) {
        Some(definition) if explain => definition.explain()?,
        Some(definition) => {
            json!({"status":"valid","workflow":definition.workflow.id,"version":definition.workflow.version,"workflowRevision":definition.digest,"steps":definition.workflow.steps.len()})
        }
        None => json!({"status":"valid"}),
    };
    result["diagnostics"] = report.to_json_value();
    if report
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.severity == Severity::Warning)
    {
        result["status"] = json!("valid-with-warnings");
    }
    Ok(result)
}
/// Run every fixture case offline. Each case reports `passed` or `failed`,
/// and the findings are those `check` reports for the same fixtures.
fn test(project: &Path, fixtures: Option<&Path>) -> Result<Value> {
    let (definition, workflow) = Definition::load_project(project)?;
    let loaded = match fixtures {
        Some(path) => scenarios::load_fixtures(path)?,
        None => {
            let path = project
                .canonicalize()
                .unwrap_or_else(|_| project.to_path_buf())
                .join(scenarios::FIXTURES_DIR);
            scenarios::load_fixtures_directory(&path)?
        }
    };
    let (cases, diagnostics) = scenarios::run_fixtures(&definition, &workflow, &loaded);
    let failed = cases
        .iter()
        .filter(|case| case["status"] == "failed")
        .count();
    Ok(json!({
        "status": if failed == 0 && diagnostics.is_empty() { "passed" } else { "failed" },
        "passed": cases.len() - failed,
        "failed": failed,
        "fixtures": cases,
        "diagnostics": registry_platform_yaml::Report::new(diagnostics).to_json_value(),
    }))
}
/// Read the file `argument` names, up to `maximum` bytes.
fn read(path: &Path, maximum: usize, argument: &str) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|_| unreadable_file(argument))?;
    read_open_file(file, maximum, argument)
}

fn read_open_file(file: File, maximum: usize, argument: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable_file(argument))?;
    if bytes.len() > maximum {
        return Err(CoordinatorError::new(
            "input-invalid",
            format!("the {argument} file exceeds {maximum} bytes"),
        )
        .suggest(format!("Keep the {argument} file within {maximum} bytes.")));
    }
    Ok(bytes)
}

fn unreadable_file(argument: &str) -> CoordinatorError {
    CoordinatorError::new("input-invalid", format!("cannot read the {argument} file"))
        .suggest(format!("Name a readable regular file with {argument}."))
}

#[cfg(unix)]
fn read_token_file(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags};

    let descriptor = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| unreadable_file("--token-file"))?;
    let file = File::from(descriptor);
    if !file
        .metadata()
        .map_err(|_| unreadable_file("--token-file"))?
        .is_file()
    {
        return Err(unreadable_file("--token-file"));
    }
    read_open_file(file, maximum, "--token-file")
}

#[cfg(not(unix))]
fn read_token_file(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| unreadable_file("--token-file"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(unreadable_file("--token-file"));
    }
    let file = File::open(path).map_err(|_| unreadable_file("--token-file"))?;
    if !file
        .metadata()
        .map_err(|_| unreadable_file("--token-file"))?
        .is_file()
    {
        return Err(unreadable_file("--token-file"));
    }
    read_open_file(file, maximum, "--token-file")
}

fn text_file(path: &Path, maximum: usize, argument: &str) -> Result<String> {
    String::from_utf8(read(path, maximum, argument)?)
        .map(|s| s.trim_end_matches(['\r', '\n']).into())
        .map_err(|_| {
            CoordinatorError::new(
                "input-invalid",
                format!("the {argument} file is not UTF-8 text"),
            )
            .suggest(format!("Write the {argument} file as UTF-8 text."))
        })
}
fn token_text_file(path: &Path, maximum: usize) -> Result<String> {
    String::from_utf8(read_token_file(path, maximum)?)
        .map(|s| s.trim_end_matches(['\r', '\n']).into())
        .map_err(|_| {
            CoordinatorError::new("input-invalid", "the --token-file file is not UTF-8 text")
                .suggest("Write the --token-file file as UTF-8 text.")
        })
}
fn runtime(cli: &Cli, declared: DeclaredPosture) -> Result<RuntimeConfig> {
    RuntimeConfig::load_with_posture(
        &runtime_config(cli)?.ok_or_else(|| {
            CoordinatorError::new("runtime-config-required", "supply --runtime-config FILE")
                .suggest("Add --runtime-config with the deployment's runtime.yaml.")
        })?,
        declared,
    )
}
fn runtime_config(cli: &Cli) -> Result<Option<PathBuf>> {
    cli.runtime_config
        .as_deref()
        .map(absolute_runtime_path)
        .transpose()
}
/// A `--runtime-config` path made absolute against the working directory, with
/// `.` and `..` resolved by name, as the runtime loader requires.
pub(crate) fn absolute_runtime_path(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path).map_err(|_| {
        CoordinatorError::new(
            "runtime-config-unresolved",
            "the --runtime-config path could not be resolved against the working directory",
        )
        .suggest("Pass --runtime-config as an absolute path.")
    })?;
    let mut normal = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normal.pop();
            }
            other => normal.push(other),
        }
    }
    Ok(normal)
}
fn validate_coordinator_peer(
    response: &reqwest::Response,
    peer_policy: PeerPolicy,
    mutation_sent: bool,
) -> Result<()> {
    validate_response_headers(response.headers(), peer_policy).map_err(|error| {
        let mut refusal = match error {
        ResponseHeaderError::DevelopmentPeer if mutation_sent => CoordinatorError::new(
            "development-peer",
            "The development Coordinator may already have applied the request.",
        )
        .suggest("Inspect the run before repeating the command."),
        ResponseHeaderError::DevelopmentPeer => CoordinatorError::new(
            "development-peer",
            "The Coordinator declared development and this command runs as production.",
        )
        .suggest("Use a production Coordinator, or declare development with --posture development or REGISTRY_STACK_POSTURE=development."),
        _ => CoordinatorError::new(
            "service-unavailable",
            "the service response headers exceeded their bounds",
        )
        .suggest("Check that --url names the Coordinator service origin."),
        };
        refusal.field = Some("/--url".into());
        refusal
    })
}

fn probe_refusal(code: &'static str, message: &'static str) -> CoordinatorError {
    let mut refusal = CoordinatorError::new(code, message)
        .suggest("Check that --url reaches the Coordinator API and the proxy preserves the response from /v1/doctor.");
    refusal.field = Some("/--url".into());
    refusal
}

async fn remote_http(
    service: &Service,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
    key: Option<&str>,
    peer_policy: PeerPolicy,
) -> Result<(reqwest::StatusCode, Value)> {
    let mut url = service.url.clone().ok_or_else(|| {
        CoordinatorError::new(
            "service-required",
            "supply --url with the authenticated Coordinator origin",
        )
        .suggest("Add --url with the Coordinator service origin, such as --url https://coordinator.example.org.")
    })?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => {
            registry_platform_httputil::loopback::loopback_address(ip.into())
        }
        Some(url::Host::Ipv6(ip)) => {
            registry_platform_httputil::loopback::loopback_address(ip.into())
        }
        _ => false,
    };
    if !(url.scheme() == "https" || url.scheme() == "http" && loopback)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(CoordinatorError::new(
            "service-invalid",
            "use an HTTPS origin or explicit loopback HTTP origin",
        )
        .suggest("Pass only the origin to --url: https://HOST[:PORT], or http://127.0.0.1:PORT for a local service, without a path, query, fragment or credentials."));
    }
    let token_path = service.token_file.as_deref().ok_or_else(|| {
        CoordinatorError::new(
            "token-file-required",
            "supply --token-file with a current access token",
        )
        .suggest("Add --token-file with the path of a file that holds a current access token.")
    })?;
    let token = zeroize::Zeroizing::new(token_text_file(token_path, 16_384)?);
    registry_platform_authcommon::validate_compact_access_token(&token).map_err(|_| {
        CoordinatorError::new(
            "token-invalid",
            "the token file must contain one compact access token",
        )
        .suggest("Write one current compact access token, three dot-separated parts, into the --token-file file.")
    })?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| {
            CoordinatorError::new("service-unavailable", "cannot initialize the HTTP client")
        })?;
    let is_mutation = method != reqwest::Method::GET;
    if is_mutation {
        let mut probe = url.clone();
        probe.set_path("/v1/doctor");
        let response = client.get(probe).send().await.map_err(|_| {
            probe_refusal(
                "service-unavailable",
                "the Coordinator API posture probe could not answer",
            )
        })?;
        let mut marks = response.headers().get_all("registry-posture").iter();
        if marks
            .next()
            .is_some_and(|mark| mark != "production" && mark != "development")
            || marks.next().is_some()
        {
            return Err(probe_refusal(
                "probe-posture-invalid",
                "the Coordinator API posture probe returned a malformed or repeated Registry-Posture header",
            ));
        }
        validate_coordinator_peer(&response, peer_policy, false)?;
        // The doctor handler answers 200 on success and 401 without a bearer token.
        if !matches!(
            response.status(),
            reqwest::StatusCode::OK | reqwest::StatusCode::UNAUTHORIZED
        ) {
            return Err(probe_refusal(
                "service-unavailable",
                "the Coordinator API posture probe returned an unexpected status",
            ));
        }
    }
    url.set_path(path.split('?').next().unwrap_or(path));
    url.set_query(path.split_once('?').map(|(_, q)| q));
    let mut request = client.request(method, url).bearer_auth(token.as_str());
    if let Some(body) = body {
        request = request.json(&body);
    }
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    let response = request.send().await.map_err(|_| {
        CoordinatorError::new(
            "service-unavailable",
            "the service could not answer; inspect the original run before retrying",
        )
        .suggest("Check that --url reaches the running Coordinator service, then inspect the original run before repeating the command.")
    })?;
    validate_coordinator_peer(&response, peer_policy, is_mutation)?;
    let status = response.status();
    let bytes = registry_platform_httputil::read_bounded(response, 1_048_576)
        .await
        .map_err(|_| {
            CoordinatorError::new(
                "service-unavailable",
                "the service response exceeded its bound",
            )
            .suggest("Check that --url names the Coordinator service origin, not another service.")
        })?;
    let value = registry_platform_canonical_json::parse_json_strict(&bytes).map_err(|_| {
        CoordinatorError::new(
            "service-unavailable",
            "the service response was not bounded JSON",
        )
        .suggest("Check that --url names the Coordinator service origin, not another service.")
    })?;
    Ok((status, value))
}

async fn remote(
    service: &Service,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
    key: Option<&str>,
    peer_policy: PeerPolicy,
) -> Result<Value> {
    let (status, value) = remote_http(service, method, path, body, key, peer_policy).await?;
    if !status.is_success() {
        return Err(remote_refusal(status, &value));
    }
    Ok(value)
}

fn remote_refusal(status: reqwest::StatusCode, value: &Value) -> CoordinatorError {
    let (code, message, action) = if status.is_server_error() {
        (
            "service-unavailable",
            "the service could not complete the operation",
            "restore service availability and inspect the original run before attempting same-command recovery",
        )
    } else {
        (
            "service-refused",
            "the authenticated service refused the operation",
            "inspect caller policy and current run status before repeating the operation",
        )
    };
    let problem = value["code"].as_str().and_then(ProblemCode::from_code);
    let detail = value["detail"]
        .as_str()
        .map(escape_controls)
        .filter(|text| text.len() <= 256)
        .unwrap_or_else(|| message.to_owned());
    CoordinatorError::new(
        code,
        with_reference(detail, problem, value["traceId"].as_str()),
    )
    .suggest(problem.and_then(refusal_advice).unwrap_or(action))
}

async fn retain(
    service: &Service,
    before: chrono::DateTime<chrono::Utc>,
    limit: u32,
    apply: bool,
    peer_policy: PeerPolicy,
) -> Result<Value> {
    let body = if apply {
        json!({"before": before, "limit": limit})
    } else {
        json!({"before": before, "limit": limit, "dryRun": true})
    };
    let (status, value) = remote_http(
        service,
        reqwest::Method::POST,
        "/v1/retention",
        Some(body),
        None,
        peer_policy,
    )
    .await?;
    if !status.is_success() {
        if !apply
            && status == reqwest::StatusCode::BAD_REQUEST
            && value["code"].as_str().and_then(ProblemCode::from_code)
                == Some(ProblemCode::RequestInvalid)
        {
            return Err(CoordinatorError::new(
                "service-refused",
                with_reference(
                    RETAIN_PREVIEW_UNSUPPORTED_MESSAGE.to_owned(),
                    Some(ProblemCode::RequestInvalid),
                    value["traceId"].as_str(),
                ),
            )
            .suggest(RETAIN_PREVIEW_UNSUPPORTED_ADVICE));
        }
        return Err(remote_refusal(status, &value));
    }
    validate_retain_response(value, apply)
}

fn validate_retain_response(value: Value, apply: bool) -> Result<Value> {
    let object = value
        .as_object()
        .ok_or_else(|| malformed_retain_response(apply))?;
    if apply {
        if object.len() == 1 {
            if let Some(erased) = object.get("erased").and_then(Value::as_u64) {
                return Ok(json!({"applied": true, "erased": erased}));
            }
        }
    } else if object.len() == 2 && object.get("dryRun").and_then(Value::as_bool) == Some(true) {
        if let Some(eligible) = object.get("eligible").and_then(Value::as_u64) {
            return Ok(json!({"applied": false, "dryRun": true, "eligible": eligible}));
        }
    }
    Err(malformed_retain_response(apply))
}

fn malformed_retain_response(apply: bool) -> CoordinatorError {
    let message = if apply {
        "the service returned an unexpected retention response; retention outcome could not be confirmed"
    } else {
        "the service returned an unexpected retention preview response; retention outcome could not be confirmed"
    };
    CoordinatorError::new("service-unavailable", message).suggest(
        "Check that --url names a matching Coordinator service and run coordinatorctl doctor before repeating the command.",
    )
}
/// Name the problem code and trace identifier a refusal carries, so an
/// operator can look the code up and find the request in the service's logs.
/// Only a code from the closed vocabulary and a well-formed W3C trace
/// identifier are echoed.
fn with_reference(detail: String, problem: Option<ProblemCode>, trace: Option<&str>) -> String {
    let trace = trace.and_then(|trace| registry_platform_httpsec::TraceId::parse(trace).ok());
    match (problem, trace) {
        (Some(problem), Some(trace)) => {
            format!("{detail} (problem {}, trace {trace})", problem.code())
        }
        (Some(problem), None) => format!("{detail} (problem {})", problem.code()),
        (None, Some(trace)) => format!("{detail} (trace {trace})"),
        (None, None) => detail,
    }
}
/// Escape every C0, DEL and C1 control character in service-supplied text.
/// JSON output leaves DEL and C1 raw, so a refusal message could otherwise
/// drive the terminal that shows the report.
fn escape_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}
/// The fix for a problem code the service returns, in this command line's
/// terms. Only the code is read from a problem document: the service's own
/// text is shown as the message, never as the suggested action.
fn refusal_advice(problem: ProblemCode) -> Option<&'static str> {
    Some(match problem {
        ProblemCode::AuthenticationRefused => "Write a current access token, issued by the deployment's configured issuer to an admitted client, into the --token-file file.",
        ProblemCode::OperationNotAuthorized => "Use a token whose client and scopes match an access profile with the required role (actsAs: requester or operator) listed in the matching startingProfiles, operatorProfiles, or recoveryProfiles.",
        ProblemCode::WorkflowNotServed => "Name a workflow this deployment serves; its operator lists them with coordinatorctl deployment-status.",
        ProblemCode::RunNotVisible => "Check --run; a requester reaches only the runs it started in workflows whose startingProfiles list it, and an operator reaches only workflows whose operatorProfiles list it.",
        ProblemCode::InputInvalid => "Correct the --input file to satisfy the workflow's declared input schema and value bounds.",
        ProblemCode::CallContextRequired => "Use a Coordinator that supports party calls and start the workflow from a page with the party selected. coordinatorctl start cannot supply a verified call context.",
        ProblemCode::RequestActingForInvalid => "Use a lowercase, hyphenated party UUID in --input. Check that the token issuer supplies a sub claim of 1 to 512 visible ASCII characters.",
        ProblemCode::IdempotencyKeyInvalid => "Write an idempotency key of 1 to 256 bytes into the --key-file file.",
        ProblemCode::IdempotencyKeyReused => "To avoid a duplicate run, retry as the original caller with the original input, workflow, revision and idempotency key. If acting for a party, use the same actor and party. For signed page context, retry from the page.",
        ProblemCode::WorkflowRevisionMismatch => "Discover the active workflow revision before starting new work. To recover an earlier admission, retain its original workflow revision, caller identity, key and input.",
        ProblemCode::AdmissionRecoveryOnly => "This instance runs in recovery-only mode and admits no runs; send starts to the ordinary service.",
        ProblemCode::AdmissionHeld => "Starts stay held after a restore; once execution hold is released, admission history is complete and the prior deployment is fenced, an operator runs coordinatorctl release-admission-hold --reason-code database-restore --operator-reference REFERENCE --admission-history-complete --prior-deployment-fenced.",
        ProblemCode::ExecutionHeld => "Execution is under restore hold; once fencing and reconciliation evidence is recorded, an operator runs coordinatorctl release-restore-hold --reason-code database-restore --operator-reference REFERENCE.",
        ProblemCode::RestoreHoldRequired => "Run coordinatorctl restore-hold first, then complete-execution-recovery while that hold remains.",
        ProblemCode::RestoreUnresolved => "Find held work with coordinatorctl doctor and inspect, reconcile uncertain mutations and complete execution recovery where the history allows, then release the hold again.",
        ProblemCode::RestoreLeaseIncompatible => "Held work no longer matches its protected definition or prepared command; restore the run snapshots and prepared commands exactly as backed up, with the state keys and Coordinator version that wrote them, then run complete-execution-recovery again while execution hold remains.",
        ProblemCode::RestoreReviewRequired => "Pass --execution-history-complete and --prior-deployment-fenced only once both are established and recorded.",
        ProblemCode::RetryRefused => "Inspect the run: retry-same applies only to held work before its original deadline; cancel the run when no further execution is appropriate.",
        ProblemCode::RunDefinitionIncompatible => "This service's Coordinator version cannot interpret the run's pinned definition, so it holds the run and refuses to retry, reconcile or cancel it; only a Coordinator release that accepts that definition can.",
        ProblemCode::ReceiptExpired => "Consult the receiving product's own records for the original command rather than inferring it was not sent, and cancel the run when no further execution is appropriate.",
        ProblemCode::EventInvalid => "Correct the producer event contract or the reviewed trigger's event schema and input mapping before retrying delivery.",
        ProblemCode::EventTooLarge => "Project fewer or smaller fields into the producer's event so it fits the 131072-byte event value profile, then redeliver it.",
        ProblemCode::EventUnauthenticated => "Sign the webhook ID, timestamp and exact body with the key configured for this trigger URL, within 300 seconds.",
        ProblemCode::EvaluationUncertain => "Inspect the run and cancel it when no further execution is appropriate; retry-same never reevaluates an evaluation that may have completed.",
        ProblemCode::MutationUncertain => "Inspect the run and cancel it when no further execution is appropriate; retry-same never repeats an unkeyed mutation that may have completed.",
        ProblemCode::RunPayloadErased => "Retention erased this run's payloads; inspect it, but it can no longer be retried or reconciled.",
        ProblemCode::BindingConflict => "Restore the run's original connection settings in the runtime file and restart the service before retrying.",
        ProblemCode::BindingLiveConflict => "Restore the original connection settings live runs use, or start the service with --recovery-only to investigate.",
        ProblemCode::ReconcileRefused => "Inspect the run: reconcile applies to a held mutation with a prepared command, its original binding and no active lease; use retry-same for a read.",
        ProblemCode::ReconcileUnsupported => "This operation has no original-result lookup; consult the receiving product's records and cancel the held run when no further execution is appropriate.",
        ProblemCode::CheckNotWaiting => "Run coordinatorctl inspect for the run; Check now applies only to a step that is waiting for a result.",
        ProblemCode::ReconcileRaced => "Inspect the run again; its progress changed during reconciliation.",
        ProblemCode::DeploymentActivationChanged => "An apply changed the active packages; restart the service with the runtime file that apply used.",
        ProblemCode::DeploymentRefused => "Run coordinatorctl deployment-status with the service's runtime file; it names the failing check and its fix.",
        ProblemCode::ServiceUnavailable => "Restore the service's database connectivity, durable audit stream and access to its configured token issuer, then inspect the original run before repeating the same command.",
        ProblemCode::AuditResponseUnavailable => "The operation may have completed; inspect the run, or run doctor for a deployment-wide action, before repeating it.",
        ProblemCode::RequestReasonInvalid => "Pass a valid --reason-code and, when required, an --operator-reference such as INC-1482 (1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit).",
        ProblemCode::RequestRetentionInvalid => "Choose a --before cutoff in the past.",
        ProblemCode::ActingForUnsupported
        | ProblemCode::CallContextInvalid
        | ProblemCode::DefinitionRefused
        | ProblemCode::RequestBodyTooLarge
        | ProblemCode::RequestInvalid
        | ProblemCode::RequestLimitOutOfRange
        | ProblemCode::RequestMethodNotAllowed
        | ProblemCode::RequestNotFound
        | ProblemCode::RequestUnprocessable
        | ProblemCode::RequestUnsupportedMediaType
        | ProblemCode::RuntimeFailure => return None,
    })
}
async fn execute(
    cli: &Cli,
    declared: DeclaredPosture,
    explicit_settings: &mut Option<Vec<registry_cli_report::ExplicitSettingLine>>,
) -> Result<Value> {
    // Every typed command reads the service through the declared posture.
    let peer = crate::adapters::peer_policy(declared.posture);
    match &cli.command {
        Command::RstackDev(_) => unreachable!("development runner handles its own output"),
        Command::Api(_) | Command::Connection { .. } => {
            unreachable!("API commands handle their output before report dispatch")
        }
        Command::Serve { .. } => {
            unreachable!("serve replaces the ctl process before report dispatch")
        }
        Command::Provision(_) => {
            unreachable!("provision writes its own report before report dispatch")
        }
        Command::Init { directory, id } => {
            let created = project::init(directory, id.as_deref())?;
            Ok(json!({"status":"initialized","project":directory,"created":created}))
        }
        Command::Generate {
            topic: GenerateTopic::IdentityFacts { output, issuer },
        } => {
            let path = cli
                .runtime_config
                .as_ref()
                .filter(|path| path.is_absolute())
                .ok_or_else(|| {
                    CoordinatorError::new(
                        "coordinator.command.usage",
                        "an absolute --runtime-config path is required",
                    )
                    .suggest("Supply --runtime-config ABS.")
                    .with_exit(2)
                })?;
            let runtime = RuntimeConfig::load_with_posture(path, declared)?;
            // A resolver that cannot be built leaves the call context key
            // set not compared; the facts never refuse over it.
            let secrets = runtime
                .secret_providers
                .resolver(runtime.development.as_ref())
                .unwrap_or_else(|_| registry_platform_config::SecretResolver::disabled());
            identity_facts::write(
                &deployment::config(&runtime)?.authentication,
                &secrets,
                issuer.as_deref(),
                path,
                output,
            )?;
            Ok(json!({"status":"generated","output":output}))
        }
        Command::Check {
            project,
            explain,
            deny_warnings,
            environment,
            ..
        } => check(
            project.as_deref(),
            runtime_config(cli)?.as_deref(),
            *explain,
            *deny_warnings,
            *environment,
            declared,
            explicit_settings,
        ),
        Command::Explain {
            topic: Some(ExplainTopic::Transforms),
            ..
        } => Ok(crate::functions::explain()),
        Command::Explain { project, .. } => check(
            project.as_deref(),
            runtime_config(cli)?.as_deref(),
            true,
            false,
            false,
            declared,
            explicit_settings,
        ),
        Command::Test { project, fixtures } => test(project, fixtures.as_deref()),
        Command::Package { project, output } => {
            Ok(json!({"packageDigest":deployment::package(project,output)?,"root":output}))
        }
        Command::Plan { remove_workflow }
        | Command::Apply {
            remove_workflow, ..
        } => {
            let apply = matches!(cli.command, Command::Apply { .. });
            let r = runtime(cli, declared)?;
            let workflows = deployment::load_workflows(deployment::config(&r)?)?;
            let store = deployment::open_ctl(&r, apply).await?;
            if apply {
                let result = if matches!(
                    cli.command,
                    Command::Apply {
                        initial_only: true,
                        ..
                    }
                ) {
                    deployment::apply_initial(&store, &r, &workflows).await?
                } else {
                    deployment::apply(&store, &r, &workflows, remove_workflow).await?
                };
                serde_json::to_value(result).map_err(|_| {
                    CoordinatorError::new("output-unavailable", "cannot encode activation")
                })
            } else {
                deployment::plan(&store, &r, &workflows, remove_workflow).await
            }
        }
        Command::DeploymentStatus => {
            let r = runtime(cli, declared)?;
            let workflows = deployment::load_workflows(deployment::config(&r)?)?;
            workflows.validate(&r)?;
            let store = deployment::open_ctl(&r, false).await?;
            let (active, held_runs, findings) =
                deployment::check_status(&store, &r, workflows.digest()).await?;
            let d = deployment::config(&r)?;
            Ok(
                json!({"status":"checked","databaseId":d.database_id,"workflowsDigest":workflows.digest(),"workflows":workflows.package_digests(),"schemaVersion":crate::store::SCHEMA_VERSION,"runtimeRole":d.runtime_role,"active":active,"heldRuns":held_runs,"diagnostics":findings}),
            )
        }
        Command::Openapi => Ok(http::openapi()),
        Command::Types {
            project,
            language,
            output,
        } => {
            let definition = Definition::load(project)?;
            let language = match language {
                SdkLanguage::Typescript => crate::sdk::Language::Typescript,
                SdkLanguage::Python => crate::sdk::Language::Python,
            };
            let source = crate::sdk::generate(&definition, language)?;
            std::fs::write(output, source).map_err(|_| {
                CoordinatorError::new(
                    "output-unavailable",
                    "cannot write the typed workflow client",
                )
                .suggest("Name a writable output file.")
            })?;
            Ok(
                json!({"status":"exported","output":output,"workflow":definition.workflow.id,"workflowRevision":definition.digest}),
            )
        }
        Command::Workflow { workflow, service } => {
            if !crate::definition::valid_name(workflow) {
                return Err(CoordinatorError::new(
                    "input-invalid",
                    "supply a bounded workflow identifier",
                ));
            }
            remote(
                service,
                reqwest::Method::GET,
                &format!("/v1/workflows/{workflow}"),
                None,
                None,
                peer,
            )
            .await
        }
        Command::Start {
            workflow,
            workflow_revision,
            input,
            key_file,
            service,
        } => {
            let input = registry_platform_canonical_json::parse_json_strict(&read(
                input, 65_536, "--input",
            )?)
            .map_err(|_| {
                CoordinatorError::new("input-invalid", "input must be unambiguous JSON").suggest(
                    "Write the --input file as one JSON value without duplicate member names.",
                )
            })?;
            let key = text_file(key_file, 256, "--key-file")?;
            remote(
                service,
                reqwest::Method::POST,
                "/v1/runs",
                Some(
                    json!({"workflow":workflow,"workflowRevision":workflow_revision,"input":input}),
                ),
                Some(&key),
                peer,
            )
            .await
        }
        Command::Status { run, service } => {
            remote(
                service,
                reqwest::Method::GET,
                &format!("/v1/runs/{run}"),
                None,
                None,
                peer,
            )
            .await
        }
        Command::List {
            limit,
            cursor,
            state,
            attention,
            proposal,
            turn,
            outcome,
            service,
        } => {
            let mut query = format!("/v1/runs?limit={limit}");
            if let Some(cursor) = cursor {
                query.push_str("&cursor=");
                query.push_str(cursor);
            }
            if let Some(state) = state {
                query.push_str("&state=");
                query.push_str(state.as_str());
            }
            if let Some(attention) = attention {
                query.push_str("&attention=");
                query.push_str(if *attention { "true" } else { "false" });
            }
            if let Some(proposal) = proposal {
                query.push_str(&format!("&proposal={proposal}"));
            }
            if let Some(turn) = turn {
                query.push_str("&turn=");
                query.push_str(turn.as_str());
            }
            if let Some(outcome) = outcome {
                query.push_str("&outcome=");
                query.push_str(outcome);
            }
            remote(service, reqwest::Method::GET, &query, None, None, peer).await
        }
        Command::Inspect { run, service } => {
            remote(
                service,
                reqwest::Method::GET,
                &format!("/v1/runs/{run}/inspect"),
                None,
                None,
                peer,
            )
            .await
        }
        Command::RetrySame {
            run,
            reason_code,
            operator_reference,
            service,
        }
        | Command::Cancel {
            run,
            reason_code,
            operator_reference,
            service,
        }
        | Command::Reconcile {
            run,
            reason_code,
            operator_reference,
            service,
        } => {
            let reason = CoordinatorReason {
                reason_code: *reason_code,
                operator_reference: operator_reference.clone(),
            };
            validate_reason(&reason, false)?;
            let action = match cli.command {
                Command::RetrySame { .. } => "retry-same",
                Command::Cancel { .. } => "cancel",
                _ => "reconcile",
            };
            let body = serde_json::to_value(&reason).map_err(|_| {
                CoordinatorError::new("output-unavailable", "cannot encode operator reason")
            })?;
            remote(
                service,
                reqwest::Method::POST,
                &format!("/v1/runs/{run}/{action}"),
                Some(body),
                None,
                peer,
            )
            .await
        }
        Command::CheckNow { run, step, service } => {
            remote(
                service,
                reqwest::Method::POST,
                &format!("/v1/runs/{run}/check"),
                Some(json!({"step":step})),
                None,
                peer,
            )
            .await
        }
        Command::Doctor { service } => {
            remote(
                service,
                reqwest::Method::GET,
                "/v1/doctor",
                None,
                None,
                peer,
            )
            .await
        }
        Command::RestoreHold {
            reason_code,
            operator_reference,
            service,
        } => {
            let reason = CoordinatorReason {
                reason_code: *reason_code,
                operator_reference: operator_reference.clone(),
            };
            validate_reason(&reason, false)?;
            let body = serde_json::to_value(&reason).map_err(|_| {
                CoordinatorError::new("output-unavailable", "cannot encode operator reason")
            })?;
            remote(
                service,
                reqwest::Method::POST,
                "/v1/restore-hold",
                Some(body),
                None,
                peer,
            )
            .await
        }
        Command::ReleaseRestoreHold {
            reason_code,
            operator_reference,
            service,
        } => {
            let reason = CoordinatorReason {
                reason_code: *reason_code,
                operator_reference: Some(operator_reference.clone()),
            };
            validate_reason(&reason, true)?;
            let body = serde_json::to_value(&reason).map_err(|_| {
                CoordinatorError::new("output-unavailable", "cannot encode operator reason")
            })?;
            remote(
                service,
                reqwest::Method::POST,
                "/v1/release-restore-hold",
                Some(body),
                None,
                peer,
            )
            .await
        }
        Command::ReleaseAdmissionHold {
            reason_code,
            operator_reference,
            admission_history_complete,
            prior_deployment_fenced,
            service,
        } => {
            remote(
                service,
                reqwest::Method::POST,
                "/v1/release-admission-hold",
                Some(json!({
                    "reasonCode": reason_code.as_str(),
                    "operatorReference": operator_reference.as_str(),
                    "admissionHistoryComplete": admission_history_complete,
                    "priorDeploymentFenced": prior_deployment_fenced,
                })),
                None,
                peer,
            )
            .await
        }
        Command::CompleteExecutionRecovery {
            reason_code,
            operator_reference,
            execution_history_complete,
            prior_deployment_fenced,
            service,
        } => {
            remote(
                service,
                reqwest::Method::POST,
                "/v1/complete-execution-recovery",
                Some(json!({
                    "reasonCode": reason_code.as_str(),
                    "operatorReference": operator_reference.as_str(),
                    "executionHistoryComplete": execution_history_complete,
                    "priorDeploymentFenced": prior_deployment_fenced,
                })),
                None,
                peer,
            )
            .await
        }
        Command::Retain {
            before,
            limit,
            apply,
            service,
        } => retain(service, *before, *limit, *apply, peer).await,
    }
}

fn bounded_list_cursor(value: &str) -> std::result::Result<String, String> {
    if value.is_empty()
        || value.len() > 4096
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err("cursor must be the bounded opaque value returned by the service".into());
    }
    Ok(value.to_owned())
}
fn list_outcome(value: &str) -> std::result::Result<String, String> {
    if !crate::definition::valid_name(value) {
        return Err(
            "outcome must be a workflow outcome name: 1 to 64 letters, digits, hyphens or underscores"
                .into(),
        );
    }
    Ok(value.to_owned())
}
/// The arguments only the commands that call the service take.
const SERVICE_ARGUMENTS: [&str; 2] = ["--url", "--token-file"];
/// Describe a command line clap refused by the argument it names, never by a
/// value the operator typed, and say what fixes that mistake.
fn usage(error: &clap::Error, arguments: &[String]) -> CoordinatorError {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let cli = Cli::command();
    let command = arguments
        .iter()
        .skip(1)
        .find_map(|argument| cli.find_subcommand(argument));
    let help = match command {
        Some(command) => format!("`coordinatorctl {} --help`", command.get_name()),
        None => "`coordinatorctl --help`".to_owned(),
    };
    let named = refused_arguments(error);
    let all = named.join(", ");
    let (message, action) = match (error.kind(), named.first()) {
        (ErrorKind::UnknownArgument, Some(name)) => match command {
            Some(command)
                if command
                    .get_arguments()
                    .any(|known| known.get_long() == name.strip_prefix("--")) =>
            {
                (
                    format!("{name} is written before the command"),
                    format!(
                        "Write {name} after {}, as {help} shows.",
                        command.get_name()
                    ),
                )
            }
            Some(command) if SERVICE_ARGUMENTS.contains(&name.as_str()) => (
                format!("{} does not take {name}", command.get_name()),
                format!("Remove {name}: {} calls no service.", command.get_name()),
            ),
            _ => (
                format!("unexpected argument {name}"),
                format!("Remove {name}; {help} lists the accepted arguments."),
            ),
        },
        (ErrorKind::MissingRequiredArgument, Some(_)) => (
            format!("missing required argument {all}"),
            format!("Add {all}; {help} describes it."),
        ),
        // A required argument the command's own definition relaxes, so that a
        // global flag given before the command satisfies it, is checked when
        // its value is read and names no argument.
        (ErrorKind::MissingRequiredArgument, None) => (
            "missing required argument".to_owned(),
            format!("Add the missing argument; {help} describes it."),
        ),
        (ErrorKind::InvalidValue | ErrorKind::ValueValidation, Some(name)) => (
            format!("invalid value for {name}"),
            match error.get(ContextKind::ValidValue) {
                Some(ContextValue::Strings(values)) if !values.is_empty() => {
                    format!("Use one of {} for {name}.", values.join(", "))
                }
                _ => format!("Correct the value of {name}; {help} describes it."),
            },
        ),
        (ErrorKind::ArgumentConflict, Some(_)) => (
            format!("conflicting use of {all}"),
            format!("Keep only one of the conflicting arguments; {help} describes them."),
        ),
        (ErrorKind::InvalidSubcommand, _) => (
            "unrecognized command".to_owned(),
            match error.get(ContextKind::SuggestedSubcommand) {
                Some(ContextValue::Strings(names)) if !names.is_empty() => format!(
                    "Use `coordinatorctl {}`, or a command `coordinatorctl --help` lists.",
                    names[0]
                ),
                _ => "Use a command `coordinatorctl --help` lists.".to_owned(),
            },
        ),
        (ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand, _) => {
            (
                "missing command".to_owned(),
                "Name a command; `coordinatorctl --help` lists them.".to_owned(),
            )
        }
        _ => (
            "the command line is incomplete or contains an unsupported argument".to_owned(),
            format!("Run {help} for the accepted arguments."),
        ),
    };
    CoordinatorError::new("coordinator.cli.usage", message).suggest(action)
}
/// The argument names clap refused, without any value. An unknown argument
/// is the operator's own token, so it is named only when it has the shape of
/// a long option, and only up to any `=`.
fn refused_arguments(error: &clap::Error) -> Vec<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let names = match error.get(ContextKind::InvalidArg) {
        Some(ContextValue::String(name)) => vec![name.as_str()],
        Some(ContextValue::Strings(names)) => names.iter().map(String::as_str).collect(),
        _ => Vec::new(),
    };
    names
        .into_iter()
        .filter_map(|name| {
            if error.kind() == ErrorKind::UnknownArgument {
                let option = name.split('=').next()?;
                let flag = option.strip_prefix("--")?;
                let shaped = !flag.is_empty()
                    && flag.chars().all(|character| {
                        character.is_ascii_lowercase()
                            || character.is_ascii_digit()
                            || character == '-'
                    });
                shaped.then(|| option.to_owned())
            } else {
                name.split_whitespace().next().map(str::to_owned)
            }
        })
        .collect()
}
pub async fn run() -> std::process::ExitCode {
    let os_arguments = std::env::args_os().collect::<Vec<_>>();
    let format_requested = os_arguments.iter().any(|argument| {
        argument == "--format" || argument.to_string_lossy().starts_with("--format=")
    });
    let cli = match Cli::try_parse_from(&os_arguments) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            let _ = error.print();
            return std::process::ExitCode::SUCCESS;
        }
        Err(error) => {
            let arguments = os_arguments
                .iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            let error = usage(&error, &arguments);
            let json = arguments
                .windows(2)
                .any(|pair| pair == ["--format", "json"])
                || arguments.iter().any(|argument| argument == "--format=json");
            if json {
                return report_exit(write_report(false, "usage", failure_value(&error, 2)), 2);
            }
            eprint!("{}", error.report().render_human());
            return std::process::ExitCode::from(2);
        }
    };
    if let Command::RstackDev(args) = cli.command {
        return tokio::task::spawn_blocking(move || {
            registry_rstack_dev::run(args, &mut std::io::stdout(), &mut std::io::stderr())
        })
        .await
        .unwrap_or(std::process::ExitCode::FAILURE);
    }
    let posture_flag = match &cli.command {
        Command::Provision(args) => args.posture.as_deref().or(cli.posture.as_deref()),
        _ => cli.posture.as_deref(),
    };
    let production = matches!(
        cli.command,
        Command::Check {
            production: true,
            ..
        }
    );
    let posture_error = |code, message, action| {
        let error = CoordinatorError::new(code, message)
            .suggest(action)
            .with_exit(2);
        match cli.format {
            Format::Human => eprint!("{}", error.report().render_human()),
            Format::Json => {
                return report_exit(
                    write_report(false, cli.command.name(), failure_value(&error, 2)),
                    2,
                )
            }
        }
        std::process::ExitCode::from(2)
    };
    // The root and provision flags share a Clap argument ID. The parsed value
    // can lose the earlier occurrence, so check the accepted spellings here.
    if matches!(cli.command, Command::Provision(_)) {
        let postures = os_arguments
            .iter()
            .enumerate()
            .filter_map(|(index, argument)| {
                let argument = argument.to_str()?;
                if argument == "--posture" {
                    os_arguments.get(index + 1)?.to_str()
                } else {
                    argument.strip_prefix("--posture=")
                }
            });
        for posture in postures.clone() {
            if let Err(error) = registry_platform_config::declared_from(Some(posture), None) {
                return posture_error(error.code(), error.message(), error.suggested_action());
            }
        }
        if let Some(first) = postures.clone().next() {
            if postures.skip(1).any(|other| other != first) {
                return posture_error(
                    "platform.posture.conflict",
                    "the global and provision --posture flags declare different postures",
                    "Declare the posture once, or give both flags the same value.",
                );
            }
        }
    }
    if production && posture_flag == Some("development") {
        return posture_error(
            "platform.posture.conflict",
            "--production and --posture development contradict each other",
            "Use one of them.",
        );
    }
    let declared = match declared_with_production_alias(posture_flag, production) {
        Ok(declared) => declared,
        Err(error) => {
            return posture_error(error.code(), error.message(), error.suggested_action())
        }
    };
    if let Command::Serve { coordinator_bin } = &cli.command {
        return serve(&cli, coordinator_bin.as_deref(), format_requested, declared);
    }
    if let Command::Provision(args) = &cli.command {
        let format = match cli.format {
            Format::Human => registry_platform_provision::cli::OutputFormat::Human,
            Format::Json => registry_platform_provision::cli::OutputFormat::Json,
        };
        return crate::provision::run(args.clone(), format, declared).await;
    }
    let cli = match cli {
        Cli {
            command: Command::Api(args),
            ..
        } => {
            if format_requested {
                eprintln!("error: --format does not apply to api; the HTTP response bytes are written unchanged");
                return std::process::ExitCode::from(2);
            }
            return match tokio::task::spawn_blocking(move || {
                registry_cli_api::run_api("coordinator", *args)
            })
            .await
            {
                Ok(result) => api_result(result),
                Err(_) => {
                    eprintln!("error: the API request worker could not complete");
                    std::process::ExitCode::from(3)
                }
            };
        }
        Cli {
            command: Command::Connection { command },
            format,
            ..
        } => {
            if let registry_cli_api::ConnectionCommand::Check(args) = &command {
                return match registry_cli_api::run_connection_check(
                    &args.file,
                    matches!(format, Format::Json),
                    args.deny_warnings,
                    registry_platform_buildinfo::DISPLAY_VERSION,
                ) {
                    Ok(code) => std::process::ExitCode::from(code),
                    Err(error) => {
                        eprintln!("error: {error}");
                        std::process::ExitCode::from(error.exit_code())
                    }
                };
            }
            if format_requested {
                eprintln!("error: --format does not apply to connection; remove it and retry");
                return std::process::ExitCode::from(2);
            }
            return api_result(registry_cli_api::run_connection("coordinator", command));
        }
        cli => cli,
    };
    let mut explicit_settings = None;
    match execute(&cli, declared, &mut explicit_settings).await {
        Ok(value) => {
            let tested = matches!(cli.command, Command::Test { .. });
            let ok = !(tested && value["status"] == "failed");
            let written = match cli.format {
                Format::Json if matches!(cli.command, Command::Openapi) => {
                    use std::io::Write as _;
                    writeln!(std::io::stdout().lock(), "{value}")
                }
                Format::Json => write_report_with_settings(
                    ok,
                    cli.command.name(),
                    value,
                    declared,
                    explicit_settings,
                ),
                Format::Human => {
                    if let Some(diagnostics) = value["diagnostics"].as_array() {
                        if !diagnostics.is_empty() {
                            if let Ok(diagnostics) =
                                serde_json::from_value(Value::Array(diagnostics.clone()))
                            {
                                eprint!(
                                    "{}",
                                    registry_platform_yaml::Report::new(diagnostics).render_human()
                                );
                            }
                        }
                    }
                    print!("{}", render_human(&cli, &value));
                    print_explicit_settings(explicit_settings.as_deref().unwrap_or_default());
                    if matches!(cli.command, Command::Retain { apply: false, .. }) {
                        use std::io::Write as _;
                        writeln!(std::io::stderr().lock(), "{RETAIN_PREVIEW_NOTICE}")
                    } else {
                        Ok(())
                    }
                }
            };
            report_exit(written, u8::from(!ok))
        }
        Err(e) => {
            let written = match cli.format {
                Format::Human => {
                    eprint!("{}", e.report().render_human());
                    print_explicit_settings(explicit_settings.as_deref().unwrap_or_default());
                    Ok(())
                }
                Format::Json => write_report_with_settings(
                    false,
                    cli.command.name(),
                    failure_value(&e, e.exit_code),
                    declared,
                    explicit_settings,
                ),
            };
            report_exit(written, e.exit_code)
        }
    }
}

fn report_exit(written: std::io::Result<()>, exit: u8) -> std::process::ExitCode {
    if written.is_err() {
        eprintln!("error: the CLI report could not be written");
        return std::process::ExitCode::from(3);
    }
    std::process::ExitCode::from(exit)
}

fn api_result(
    result: std::result::Result<(), registry_cli_api::ApiError>,
) -> std::process::ExitCode {
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::ExitCode::from(error.exit_code())
        }
    }
}

fn serve(
    cli: &Cli,
    explicit: Option<&Path>,
    format_requested: bool,
    declared: DeclaredPosture,
) -> std::process::ExitCode {
    if format_requested {
        let error = CoordinatorError::new(
            "coordinator.cli.usage",
            "--format does not apply to serve because service output keeps the Coordinator runtime stream",
        )
        .suggest("Remove --format and retry.");
        match cli.format {
            Format::Json => {
                return report_exit(write_report(false, "usage", failure_value(&error, 2)), 2)
            }
            Format::Human => eprint!("{}", error.report().render_human()),
        }
        return std::process::ExitCode::from(2);
    }
    let Some(runtime_config) = cli.runtime_config.as_ref() else {
        let error =
            CoordinatorError::new("coordinator.cli.usage", "serve requires --runtime-config")
                .suggest("Add --runtime-config with the deployment's runtime file.");
        eprint!("{}", error.report().render_human());
        return std::process::ExitCode::from(2);
    };
    let binary = match selected_binary::resolve_managed(selected_binary::COORDINATOR, explicit) {
        Ok(Some(binary)) => binary,
        Ok(None) => explicit
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("coordinator")),
        Err(error) => {
            eprintln!("coordinatorctl serve could not select coordinator: {error}");
            return std::process::ExitCode::from(3);
        }
    };
    let mut command = std::process::Command::new(binary);
    command.arg("--runtime-config").arg(runtime_config);
    command.arg("--posture").arg(declared.posture.as_str());
    replace_with_service(command, "coordinator")
}

#[cfg(unix)]
fn replace_with_service(mut command: std::process::Command, name: &str) -> std::process::ExitCode {
    use std::os::unix::process::CommandExt as _;

    let error = command.exec();
    eprintln!("coordinatorctl serve could not start {name}: {error}");
    std::process::ExitCode::from(3)
}

#[cfg(not(unix))]
fn replace_with_service(mut command: std::process::Command, name: &str) -> std::process::ExitCode {
    match command.status() {
        Ok(status) => std::process::ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(3),
        ),
        Err(error) => {
            eprintln!("coordinatorctl serve could not start {name}: {error}");
            std::process::ExitCode::from(3)
        }
    }
}

/// The default output: a few lines a person reads. `--format json` keeps
/// the full report, and the OpenAPI document stays JSON in both formats.
fn render_human(cli: &Cli, value: &Value) -> String {
    match &cli.command {
        Command::Init { .. } => {
            let project = text(&value["project"]);
            let mut out = format!("created: {project}\n");
            for file in value["created"].as_array().into_iter().flatten() {
                out.push_str(&format!("  {}\n", text(file)));
            }
            out.push_str(&format!("next: coordinatorctl test {project}\n"));
            out
        }
        Command::Check { .. } | Command::Explain { .. } if value["steps"].is_array() => {
            render_explain(value)
        }
        Command::Explain {
            topic: Some(ExplainTopic::Transforms),
            ..
        } => render_transforms(value),
        Command::Check { .. } => {
            let mut out = String::new();
            if let Some(workflow) = value["workflow"].as_str() {
                out.push_str(&format!(
                    "Valid workflow {workflow} version {}\nDefinition: {}\n",
                    text(&value["version"]),
                    text(&value["workflowRevision"])
                ));
            }
            if cli.runtime_config.is_some() {
                out.push_str("Valid runtime configuration\n");
            }
            out
        }
        Command::Test { .. } => {
            let mut out = String::new();
            for case in value["fixtures"].as_array().into_iter().flatten() {
                let verdict = if case["status"] == "passed" {
                    "PASS"
                } else {
                    "FAIL"
                };
                out.push_str(&format!("{verdict} {}\n", text(&case["name"])));
            }
            out.push_str(&format!(
                "{} passed, {} failed\n",
                value["passed"], value["failed"]
            ));
            out
        }
        Command::Package { .. } => format!(
            "created: {}\npackage digest: {}\n",
            text(&value["root"]),
            text(&value["packageDigest"])
        ),
        Command::Openapi => format!(
            "{}\n",
            serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
        ),
        _ => serde_norway::to_string(value).unwrap_or_else(|_| format!("{value}\n")),
    }
}

/// One line per step in graph order, the triggers, then execution bounds.
fn render_explain(value: &Value) -> String {
    let listed = |values: &Value| {
        values
            .as_array()
            .into_iter()
            .flatten()
            .map(text)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut out = format!(
        "Workflow {} version {}\nDefinition: {}\nDeadline: {} seconds; outcomes: {}\n",
        text(&value["workflow"]),
        text(&value["version"]),
        text(&value["workflowRevision"]),
        value["deadlineSeconds"],
        listed(&value["outcomes"])
    );
    if let Some(target) = value["onDeadline"].as_str() {
        out.push_str(&format!(
            "Service deadline in {} seconds routes to {target} while waiting.\n",
            value["serviceDeadlineSeconds"]
        ));
    }
    out.push_str("Steps from start:\n");
    for step in value["steps"].as_array().into_iter().flatten() {
        let next = listed(&step["next"]);
        let line = match step["kind"].as_str().unwrap_or_default() {
            "wait-until" => format!("wait until {}, then {next}", mapping(&step["mapping"])),
            "wait-for" => format!(
                "wait for the {} of {}, at most {} seconds, then {}; on timeout {}; on cancel {}",
                text(&step["completion"]["name"]),
                text(&step["completion"]["step"]),
                step["timeoutSeconds"],
                text(&step["next"][0]),
                match step["onTimeout"].as_str() {
                    Some(target) => target.to_owned(),
                    None => "the run fails with wait-timed-out".to_owned(),
                },
                match step["onCancel"].as_str() {
                    Some(target) => target.to_owned(),
                    None => "the run stops with ordinary cancellation".to_owned(),
                },
            ),
            "call" => format!(
                "call {} {} ({} {}, recovery {}) with {}, then {next}",
                text(&step["connection"]),
                text(&step["operation"]),
                text(&step["product"]),
                text(&step["effect"]),
                text(&step["recovery"]),
                mapping(&step["mapping"])
            ),
            "choose" => format!(
                "choose by {}: {}",
                mapping(&step["mapping"]),
                step["cases"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(case, target)| format!("{case} -> {}", text(target)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            _ if step["mapping"].is_object() => format!(
                "finish {} with {}",
                text(&step["outcome"]),
                mapping(&step["mapping"])
            ),
            _ => format!("finish {}", text(&step["outcome"])),
        };
        out.push_str(&format!("  {}: {line}", text(&step["id"])));
        if let Some(target) = step["onFailure"].as_str() {
            out.push_str(&format!(", on exhausted availability failure {target}"));
        }
        out.push('\n');
    }
    for (id, trigger) in value["calendarTriggers"].as_object().into_iter().flatten() {
        out.push_str(&format!(
            "Calendar trigger {id}: {} in {}\n",
            text(&trigger["cron"]),
            text(&trigger["timezone"])
        ));
        let wording = &value["presentation"]["calendarTriggers"][id];
        for member in ["label", "description"] {
            if let Some(line) = wording[member].as_str() {
                out.push_str(&format!("  {member}: {line}\n"));
            }
        }
    }
    for (id, trigger) in value["eventTriggers"].as_object().into_iter().flatten() {
        out.push_str(&format!(
            "Trigger {id}: {} {}\n",
            text(&trigger["source"]),
            text(&trigger["eventType"])
        ));
        let wording = &value["presentation"]["eventTriggers"][id];
        for member in ["label", "description"] {
            if let Some(line) = wording[member].as_str() {
                out.push_str(&format!("  {member}: {line}\n"));
            }
        }
    }
    let limits = value["limits"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(limit, bound)| format!("{limit} {bound}"))
        .collect::<Vec<_>>()
        .join(", ");
    out.push_str(&format!("Transform limits: {limits}\n"));
    out.push_str(&format!("Recovery: {}\n", text(&value["recovery"])));
    out
}

/// The profile, then its helper names in lines a terminal can show.
fn render_transforms(value: &Value) -> String {
    let mut out = format!(
        "Transform helpers, profile {}\nInterpreter ABI: {}\nFunction limits: {}\nHelpers:\n",
        text(&value["profile"]),
        text(&value["interpreterAbi"]),
        value["limits"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(limit, bound)| format!("{limit} {bound}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut line = String::from(" ");
    for helper in value["helpers"].as_array().into_iter().flatten() {
        let helper = text(helper);
        if line.len() + helper.len() + 1 > 78 {
            out.push_str(&line);
            out.push('\n');
            line = String::from(" ");
        }
        line.push(' ');
        line.push_str(&helper);
    }
    out.push_str(&line);
    out.push('\n');
    out.push_str("Notes:\n");
    for note in value["notes"].as_array().into_iter().flatten() {
        out.push_str(&format!("  {}\n", text(note)));
    }
    out
}

/// A step mapping as one phrase: `f(input, step a /b)`, `{m: input /n}` or
/// one reference.
fn mapping(value: &Value) -> String {
    if let Some(function) = value["transform"].as_str() {
        let arguments = value["arguments"]
            .as_array()
            .into_iter()
            .flatten()
            .map(reference)
            .collect::<Vec<_>>();
        return format!("{function}({})", arguments.join(", "));
    }
    if let Some(fields) = value["fields"].as_object() {
        let members = fields
            .iter()
            .map(|(member, source)| format!("{member}: {}", reference(source)))
            .collect::<Vec<_>>();
        return format!("{{{}}}", members.join(", "));
    }
    reference(value)
}

fn reference(value: &Value) -> String {
    let path = value["path"]
        .as_str()
        .map(|path| format!(" {path}"))
        .unwrap_or_default();
    match value["type"].as_str() {
        Some("input") => format!("input{path}"),
        Some("step") => format!("step {}{path}", text(&value["step"])),
        _ => value["value"].to_string(),
    }
}

fn text(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string())
}

fn failure_value(error: &CoordinatorError, exit: u8) -> Value {
    json!({"status": match exit { 2 => "usage-error", 3 => "operational-failure", _ => "domain-refusal" }, "diagnostics":error.report().to_json_value()})
}

fn with_posture(mut value: Value, declared: DeclaredPosture) -> Value {
    if !value.is_object() {
        value = json!({"result": value});
    }
    value["posture"] = json!({
        "value": declared.posture.as_str(),
        "source": declared.source.as_str(),
    });
    value
}

fn print_explicit_settings(settings: &[registry_cli_report::ExplicitSettingLine]) {
    for setting in settings {
        println!("{}", setting.notice());
    }
}

fn write_report_with_settings(
    ok: bool,
    command: &str,
    mut value: Value,
    declared: DeclaredPosture,
    settings: Option<Vec<registry_cli_report::ExplicitSettingLine>>,
) -> std::io::Result<()> {
    let Some(settings) = settings else {
        return write_report(ok, command, with_posture(value, declared));
    };
    report_envelope(ok, command, &mut value);
    let report = registry_cli_report::Report::new(&value, env!("CARGO_PKG_VERSION"))
        .map_err(std::io::Error::other)?
        .with_posture(declared)
        .explicit_settings(settings);
    let explicit = serde_json::to_value(report)?;
    value["explicitProductionSettings"] = explicit["explicitProductionSettings"].clone();
    write_report(ok, command, with_posture(value, declared))
}

/// One report envelope for local commands and authenticated operation results.
pub fn write_report(ok: bool, command: &str, mut value: Value) -> std::io::Result<()> {
    use std::io::Write as _;

    if !value.is_object() {
        value = json!({"result":value});
    }
    report_envelope(ok, command, &mut value);
    let mut stdout = std::io::stdout().lock();
    if let (Some(posture), Some(value)) = (value.get("posture"), value.as_object()) {
        serde_json::to_writer(&mut stdout, &PostureReport { value, posture })?;
    } else {
        serde_json::to_writer(&mut stdout, &value)?;
    }
    writeln!(stdout)?;
    stdout.flush()
}

fn report_envelope(ok: bool, command: &str, value: &mut Value) {
    if value.get("diagnostics").is_none() {
        value["diagnostics"] = json!([]);
    }
    value["ok"] = json!(ok);
    value["command"] = json!(command);
    value["apiVersion"] = json!(CTL_REPORT_API_VERSION);
    value["kind"] = json!(CTL_REPORT_KIND);
    if value.get("status").is_none() {
        value["status"] = json!("completed");
    }
}

struct PostureReport<'a> {
    value: &'a serde_json::Map<String, Value>,
    posture: &'a Value,
}

impl serde::Serialize for PostureReport<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        #[derive(serde::Serialize)]
        struct PostureMember<'a> {
            value: &'a Value,
            source: &'a Value,
        }
        let mut map = serializer.serialize_map(Some(self.value.len()))?;
        for (key, value) in self.value {
            if !matches!(
                key.as_str(),
                "posture" | "explicitProductionSettings" | "outcome" | "diagnostics"
            ) {
                map.serialize_entry(key, value)?;
            }
        }
        map.serialize_entry(
            "posture",
            &PostureMember {
                value: &self.posture["value"],
                source: &self.posture["source"],
            },
        )?;
        for key in ["explicitProductionSettings", "outcome", "diagnostics"] {
            if let Some(value) = self.value.get(key) {
                map.serialize_entry(key, value)?;
            }
        }
        map.end()
    }
}

/// Public command tree used by the supported CLI reference generator.
pub fn command() -> clap::Command {
    Cli::command()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_context_advice_points_to_party_selection_on_a_page() {
        let advice = ProblemCode::from_code("call-context.required")
            .and_then(refusal_advice)
            .unwrap();
        assert!(advice.contains("page") && advice.contains("party"));
        assert!(advice.contains("coordinatorctl start cannot supply"));
        assert!(!advice.contains("--input"));
    }

    #[test]
    fn acting_for_invalid_advice_covers_the_starter_input_and_token_subject() {
        let advice = ProblemCode::from_code("request.acting-for-invalid")
            .and_then(refusal_advice)
            .unwrap();
        assert!(advice.contains("--input") && advice.contains("party") && advice.contains("UUID"));
        assert!(advice.contains("lowercase") && advice.contains("hyphenated"));
        assert!(advice.contains("issuer") && advice.contains("sub"));
        assert!(advice.contains("1 to 512") && advice.contains("visible ASCII"));
    }

    #[test]
    fn key_reuse_advice_recovers_the_original_start_even_when_input_is_unchanged() {
        let advice = ProblemCode::from_code("idempotency.key-reused")
            .and_then(refusal_advice)
            .unwrap()
            .to_ascii_lowercase();
        assert!(!advice.contains("with different input"), "{advice}");
        for term in ["workflow", "revision", "key", "original input", "party"] {
            assert!(advice.contains(term), "missing {term}: {advice}");
        }
        assert!(
            advice.contains("caller") || advice.contains("owner") || advice.contains("identity")
        );
    }
}

#[test]
fn the_registered_example_is_the_envelope_check_writes() {
    // The writer locks stdout, so capture its output in a separate test process.
    const CHILD: &str = "COORDINATOR_TEST_WRITE_CHECK_REPORT";
    if std::env::var_os(CHILD).is_some() {
        let declared = registry_platform_config::declared_from(None, None).unwrap();
        let check = json!({
            "status": "valid",
            "workflow": "follow-up",
            "workflowVersion": "1",
            "workflowRevision": format!("sha256:{}", "0".repeat(64)),
            "steps": 3,
            "diagnostics": [],
        });
        write_report(true, "check", with_posture(check, declared)).unwrap();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cli::the_registered_example_is_the_envelope_check_writes",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    let rendered = stdout
        .lines()
        .find(|line| line.starts_with('{'))
        .expect("check report");
    let committed = include_str!("../../../products/coordinator/examples/formats/ctl-report.json");
    let mut committed: Value = serde_json::from_str(committed).expect("example parses");
    assert!(committed["version"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));
    committed["version"] = json!(registry_platform_buildinfo::DISPLAY_VERSION);
    assert_eq!(committed, serde_json::from_str::<Value>(rendered).unwrap());
}
