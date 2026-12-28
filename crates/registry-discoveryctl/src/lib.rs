// SPDX-License-Identifier: Apache-2.0
//! Finite Registry Discovery authoring and immutable index packages.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::PathBuf;
use std::process::{Command as ProcessCommand, ExitCode};

use clap::{ArgGroup, Args, CommandFactory, Parser, Subcommand, ValueEnum};
use registry_platform_config::{
    declared_from, declared_from_with_production_alias, PostureReport, POSTURE_ENV,
};
pub use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_yaml::{Diagnostic, Report};
use registry_rstack_dev::selected_binary::{resolve_managed, HelperSpec};
use serde_json::{json, Value};

mod build;
mod index;
mod project;
mod report;
#[cfg(feature = "schema")]
pub mod schema;

/// Build identity for the independently versioned Discovery product.
pub mod build_info {
    include!(concat!(env!("OUT_DIR"), "/product_build_info.rs"));
}

pub use build::{
    fetch_dsp_dataset, package_project, package_project_at, BuildError, FetchedDspDataset,
    FetchedDspDistribution, PackagedDiscovery, DSP_WIRE_VERSION, MAX_DSP_PAGES,
};
pub use index::{inspect_index_file, IndexReport};
pub use project::{
    check_project, inspect_project, inspect_runtime_file, valid_dsp_path, ApprovedContract,
    ApprovedOrigin, AuthoredEvidenceMapping, AuthoredEvidenceTypeAlternative, CheckedProject,
    DspOriginConfig, OriginProfile, OriginsFile, ProjectError, ProjectOptions, ProjectReport,
    MAPPINGS_DIRECTORY, MAPPING_API_VERSION, MAPPING_KIND, ORIGINS_API_VERSION, ORIGINS_FILE,
    ORIGINS_KIND,
};

/// The `apiVersion` every `--format json` report carries.
pub const CTL_REPORT_API_VERSION: &str =
    "id.registrystack.org/formats/discovery/ctl-report/v1alpha1";
/// The `kind` every `--format json` report carries.
pub const CTL_REPORT_KIND: &str = "DiscoveryCtlReport";

#[derive(Debug, Parser)]
#[command(
    name = "discoveryctl",
    about = "Check and package one immutable Registry Discovery index",
    long_about = "Check and package one immutable Registry Discovery index.\n\n\
Discovery selects its immutable package directly from the runtime file, with no activation step or `status` subcommand. Run `discoveryctl check --runtime-config <FILE>` to validate the runtime file offline. When the configured package path and optional digest pin are resolved and the package directory is present on disk, it also verifies the package digest and index posture. Query `/ready` on the running `discovery` process to confirm that it loaded its immutable index and is serving with its declared posture. `/ready` does not report a package digest or activation history.",
    version = build_info::DISPLAY_VERSION
)]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

/// The clap command tree, for the generated CLI reference.
#[must_use]
pub fn command() -> clap::Command {
    Arguments::command()
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum OutputFormat {
    /// Diagnostics with their position first, then a summary line.
    #[default]
    Human,
    /// One JSON report on standard output.
    Json,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Write a local Discovery starter and its development plan.
    Init {
        /// New directory to create.
        directory: PathBuf,
    },
    #[command(name = registry_rstack_dev::COMMAND, hide = true)]
    RstackDev(registry_rstack_dev::Args),
    /// Send one raw HTTP request to a Discovery endpoint.
    Api(Box<registry_cli_api::ApiArgs>),
    /// Manage named Discovery API connections.
    Connection {
        /// Write human-readable diagnostics or one JSON report for connection check.
        #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
        #[command(subcommand)]
        command: registry_cli_api::ConnectionCommand,
    },
    /// Run the Discovery service with the selected runtime configuration.
    Serve(ServeArgs),
    /// Check an authoring project, a runtime file, or an index without
    /// network I/O.
    ///
    /// `discoveryctl check --runtime-config <FILE>` validates the runtime file
    /// offline and, when the configured package directory is present on disk,
    /// verifies its package digest and index posture. It does not query a
    /// running process. Query `/ready` on the running `discovery` service to
    /// confirm the process is serving with its declared posture. Discovery has
    /// no activation ledger or `status` subcommand.
    #[command(group(
        ArgGroup::new("input")
            .required(true)
            .multiple(true)
            .args(["project", "runtime_config", "index"])
    ))]
    Check {
        /// The authoring project directory: origins.yaml, the mappings
        /// directory, and every runtime file beside them.
        #[arg(value_name = "PROJECT")]
        project: Option<PathBuf>,
        /// Runtime configuration file, checked on its own.
        #[arg(long, value_name = "FILE")]
        runtime_config: Option<PathBuf>,
        /// One index file, as `discoveryctl package` wrote it, checked on
        /// its own exactly as `discovery --runtime-config` parses it at startup.
        #[arg(long, value_name = "FILE")]
        index: Option<PathBuf>,
        /// Declared posture: development or production. Unset means production.
        #[arg(long = "posture", value_name = "POSTURE")]
        posture: Option<String>,
        /// Check under the production posture.
        #[arg(long)]
        production: bool,
        /// Fill the runtime file's ${NAME} expressions from this process's
        /// environment and check the values they produce.
        #[arg(long)]
        environment: bool,
        /// Write human-readable diagnostics or one JSON report.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
        /// Exit 1 when the check reports a warning.
        /// Development posture listings do not count.
        #[arg(long)]
        deny_warnings: bool,
    },
    /// Fetch every enabled approved origin once and write one immutable package.
    Package {
        /// The authoring project directory: origins.yaml, the mappings
        /// directory, and every runtime file beside them.
        #[arg(value_name = "PROJECT")]
        project: PathBuf,
        /// The new directory the package is written to.
        #[arg(long, value_name = "DIRECTORY")]
        output: PathBuf,
        /// Declared posture: development or production. Unset means production.
        #[arg(long = "posture", value_name = "POSTURE")]
        posture: Option<String>,
        /// Optional operator revision recorded in the package envelope.
        #[arg(long)]
        revision: Option<String>,
    },
    /// Fetch and verify one dataset from a public DSP 2025-1 connector (experimental).
    DspDataset {
        /// Connector origin root URL (for example `https://connector.example`).
        #[arg(long, value_name = "URL")]
        root: String,
        /// Protocol base path announced by /.well-known/dspace-version (for example /protocol).
        #[arg(long = "dsp-path", value_name = "PATH")]
        dsp_path: String,
        /// Optional DSP serviceId to disambiguate multiple 2025-1 entries sharing the same path.
        #[arg(long = "service-id", value_name = "ID")]
        service_id: Option<String>,
        /// Exact dataset @id to retrieve.
        #[arg(long = "dataset-id", value_name = "ID")]
        dataset_id: String,
        /// Write a human-readable summary or one JSON report.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
        /// Declared posture: development or production. Unset means production.
        #[arg(long = "posture", value_name = "POSTURE")]
        posture: Option<String>,
    },
    /// Removed. Use `discoveryctl package`.
    #[command(hide = true, trailing_var_arg = true)]
    Build {
        #[arg(allow_hyphen_values = true)]
        _legacy_arguments: Vec<OsString>,
    },
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Runtime configuration file passed unchanged to the Discovery runtime.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,
    /// Declared posture: development or production. Unset means production.
    #[arg(long = "posture", value_name = "POSTURE")]
    posture: Option<String>,

    /// Discovery runtime executable for an unmanaged installation.
    #[arg(long, hide = true, env = "DISCOVERY_BIN", value_name = "BINARY")]
    discovery_bin: Option<PathBuf>,
}

const RETIRED_BUILD_ERROR: &str =
    "discoveryctl build was removed; use discoveryctl package with a new output directory";
const DOMAIN_REFUSAL_EXIT: u8 = 1;
const USAGE_CODE: &str = "discovery.usage.invalid-arguments";
/// The next step for a command line clap refused.
const USAGE_ACTION: &str =
    "Run discoveryctl --help, or the command with --help, and retry with the documented arguments.";

#[must_use]
pub fn main_entry() -> ExitCode {
    registry_cli_report::install_panic_hook(
        registry_cli_report::Identity {
            binary: "discoveryctl",
            api_version: CTL_REPORT_API_VERSION,
            kind: CTL_REPORT_KIND,
            version: build_info::DISPLAY_VERSION,
        },
        registry_cli_report::json_requested(std::env::args_os()),
    );
    main_entry_from(
        std::env::args_os(),
        std::env::var_os(POSTURE_ENV).as_deref(),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}

fn main_entry_from<I, T>(
    args: I,
    posture_environment: Option<&OsStr>,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let args = args.into_iter().map(Into::into).collect::<Vec<_>>();
    let machine = args
        .windows(2)
        .any(|pair| pair[0] == OsStr::new("--format") && pair[1] == OsStr::new("json"))
        || args.iter().any(|arg| arg == OsStr::new("--format=json"));
    let args = normalize_top_level_version_args(args);
    let arguments = match Arguments::try_parse_from(&args) {
        Ok(arguments) => arguments,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            let _ = write!(stdout, "{error}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            let message = registry_cli_report::usage_message(&error, &command(), &args);
            if machine {
                let usage = Diagnostic::error(USAGE_CODE, "", message, USAGE_ACTION);
                let _ = report::write(
                    &envelope("usage", report::USAGE_EXIT, json!({"diagnostics": [usage]})),
                    None,
                    stdout,
                );
            } else {
                // A diagnostic escapes line breaks, and this message has several.
                let _ = writeln!(
                    stderr,
                    "error[{USAGE_CODE}]\n  {message}\n  next: {USAGE_ACTION}"
                );
            }
            return ExitCode::from(report::USAGE_EXIT);
        }
    };
    let posture = match &arguments.command {
        Command::Check {
            posture,
            production,
            ..
        } => {
            if *production && posture.as_deref() == Some("development") {
                return posture_usage(
                    "platform.posture.conflict",
                    "--production and --posture development contradict each other",
                    "Use one of them.",
                    machine,
                    stdout,
                    stderr,
                );
            }
            Some(declared_from_with_production_alias(
                posture.as_deref(),
                *production,
                posture_environment,
            ))
        }
        Command::Package { posture, .. }
        | Command::DspDataset { posture, .. }
        | Command::Serve(ServeArgs { posture, .. }) => {
            Some(declared_from(posture.as_deref(), posture_environment))
        }
        _ => None,
    };
    let posture = match posture.transpose() {
        Ok(posture) => posture,
        Err(error) => {
            return posture_usage(
                error.code(),
                error.message(),
                error.suggested_action(),
                machine,
                stdout,
                stderr,
            )
        }
    };
    match arguments.command {
        Command::Api(args) => api_command(registry_cli_api::run_api("discovery", *args), stderr),
        Command::Connection { command, format } => {
            if let registry_cli_api::ConnectionCommand::Check(args) = &command {
                return match registry_cli_api::run_connection_check(
                    &args.file,
                    matches!(format, OutputFormat::Json),
                    args.deny_warnings,
                    build_info::DISPLAY_VERSION,
                ) {
                    Ok(code) => ExitCode::from(code),
                    Err(error) => {
                        let _ = writeln!(stderr, "error: {error}");
                        ExitCode::from(error.exit_code())
                    }
                };
            }
            if matches!(format, OutputFormat::Json) {
                let _ = writeln!(
                    stderr,
                    "error: --format json is supported only by connection check"
                );
                return ExitCode::from(report::USAGE_EXIT);
            }
            api_command(
                registry_cli_api::run_connection("discovery", command),
                stderr,
            )
        }
        Command::RstackDev(args) => registry_rstack_dev::run(args, stdout, stderr),
        Command::Serve(args) => serve(args, posture.expect("serve resolves posture"), stderr),
        Command::Check {
            project,
            runtime_config,
            index,
            environment,
            format,
            deny_warnings,
            ..
        } => check(
            &CheckRequest {
                project,
                runtime_config,
                index,
                options: ProjectOptions {
                    declared: posture.expect("check resolves posture"),
                    environment,
                },
                format,
                deny_warnings,
            },
            stdout,
            stderr,
        ),
        Command::DspDataset {
            root,
            dsp_path,
            service_id,
            dataset_id,
            format,
            ..
        } => {
            let declared = posture.expect("dsp-dataset resolves posture");
            let dsp = DspOriginConfig {
                path: dsp_path,
                service_id,
            };
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| BuildError::DatasetRuntime)
                .and_then(|runtime| {
                    runtime.block_on(fetch_dsp_dataset(&root, &dsp, &dataset_id, declared))
                });
            dataset_report(result, format, declared, stdout, stderr)
        }
        command => match run(command, posture) {
            Ok((line, diagnostics)) => {
                let _ = writeln!(stdout, "{line}");
                for diagnostic in diagnostics {
                    let _ = write!(stdout, "{}", diagnostic.render_human());
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                let _ = writeln!(stderr, "{error}");
                ExitCode::from(DOMAIN_REFUSAL_EXIT)
            }
        },
    }
}

/// Normalize exact top-level `--format <human|json> --version` / `-V`
/// invocations to bare version flags before `Arguments::try_parse_from`,
/// leaving every other invocation unchanged and `--format` scoped to its
/// subcommands.
fn normalize_top_level_version_args(args: Vec<OsString>) -> Vec<OsString> {
    match args.as_slice() {
        [bin, flag, value, version]
            if flag == OsStr::new("--format")
                && (value == OsStr::new("human") || value == OsStr::new("json"))
                && is_version_flag(version) =>
        {
            vec![bin.clone(), version.clone()]
        }
        [bin, format, version]
            if (format == OsStr::new("--format=human")
                || format == OsStr::new("--format=json"))
                && is_version_flag(version) =>
        {
            vec![bin.clone(), version.clone()]
        }
        _ => args,
    }
}

fn is_version_flag(arg: &OsStr) -> bool {
    arg == OsStr::new("--version") || arg == OsStr::new("-V")
}

fn posture_usage(
    code: &str,
    message: &str,
    action: &str,
    machine: bool,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> ExitCode {
    let usage = Diagnostic::error(code, "", message, action);
    if machine {
        let _ = report::write(
            &envelope("usage", report::USAGE_EXIT, json!({"diagnostics": [usage]})),
            None,
            stdout,
        );
    } else {
        let _ = write!(stderr, "{}", usage.render_human());
    }
    ExitCode::from(report::USAGE_EXIT)
}

fn api_command(
    result: Result<(), registry_cli_api::ApiError>,
    stderr: &mut dyn io::Write,
) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(stderr, "error: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}

struct CheckRequest {
    project: Option<PathBuf>,
    runtime_config: Option<PathBuf>,
    index: Option<PathBuf>,
    options: ProjectOptions,
    format: OutputFormat,
    deny_warnings: bool,
}

/// Run `discoveryctl check` and report every finding (CFG-CHECK-1,
/// CFG-DIAG-4): exit 0 when nothing was refused, 1 when something was or a
/// warning was reported under `--deny-warnings`, and 3 when an input could
/// not be read.
fn check(
    request: &CheckRequest,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> ExitCode {
    let mut diagnostics = Vec::new();
    let mut files = 0;
    let mut unavailable = false;
    let mut counts = None;
    if let Some(root) = &request.project {
        let inspected = inspect_project(root, request.options);
        unavailable |= inspected.unavailable;
        files += inspected.report.files_checked().unwrap_or(0);
        counts = inspected
            .project
            .as_ref()
            .map(|project| (project.origins.len(), project.mappings.len()));
        diagnostics.extend(inspected.report.into_diagnostics());
    }
    if let Some(path) = &request.runtime_config {
        let (checked, missing) =
            inspect_runtime_file(path, request.options.environment, request.options.declared);
        unavailable |= missing;
        files += checked.files_checked().unwrap_or(0);
        diagnostics.extend(checked.into_diagnostics());
    }
    let mut index = None;
    if let Some(path) = &request.index {
        let checked = inspect_index_file(path);
        unavailable |= checked.unavailable;
        files += checked.report.files_checked().unwrap_or(0);
        index = checked.index;
        if let Some(index) = &index {
            let mut posture = PostureReport::new(request.options.declared);
            registry_discovery::record_index_posture(index, &mut posture, |host| {
                registry_platform_httputil::loopback::loopback_host(host).is_some()
            });
            diagnostics.extend(posture.diagnostics(path));
        }
        diagnostics.extend(checked.report.into_diagnostics());
    }
    let mut report = Report::new(diagnostics);
    report.set_files_checked(files);
    if let Some(root) = &request.project {
        registry_platform_config::apply_check_acceptances(root, &mut report);
        files = report.files_checked().unwrap_or(files);
    }
    let exit = if unavailable {
        report::OPERATIONAL_FAILURE_EXIT
    } else if report.has_errors()
        || (request.deny_warnings
            && registry_platform_config::has_denied_warnings(report.diagnostics()))
    {
        DOMAIN_REFUSAL_EXIT
    } else {
        0
    };

    if request.format == OutputFormat::Json {
        let mut body = json!({
            "filesChecked": files,
            "errors": report.error_count(),
            "warnings": report.warning_count(),
            "diagnostics": report.to_json_value(),
        });
        if let Some((origins, mappings)) = counts {
            body["origins"] = json!(origins);
            body["mappings"] = json!(mappings);
        }
        if let Some(index) = &index {
            let mut summary = json!({
                "origins": index.origins.len(),
                "services": index.services.len() + index.data_services.len(),
                "mappings": index.mappings.len(),
                "catalogRevision": index.catalog_revision,
                "mappingRevision": index.mapping_revision,
            });
            if !index.dsp_datasets.is_empty() {
                summary["dspDatasets"] = json!(index.dsp_datasets.len());
            }
            body["index"] = summary;
        }
        let _ = report::write(
            &envelope("check", exit, body),
            Some(request.options.declared),
            stdout,
        );
    } else if exit == 0 {
        if let Some((origins, mappings)) = counts {
            let _ = writeln!(stdout, "valid origins={origins} mappings={mappings}");
        }
        if let Some(index) = &index {
            let _ = writeln!(
                stdout,
                "valid index origins={} services={} mappings={} catalogRevision={} \
                 mappingRevision={}",
                index.origins.len(),
                index.services.len() + index.data_services.len(),
                index.mappings.len(),
                index.catalog_revision,
                index.mapping_revision
            );
        }
        let _ = write!(stdout, "{}", report.render_human());
    } else {
        let sentence = if exit == report::OPERATIONAL_FAILURE_EXIT {
            "discoveryctl check could not read all of its input."
        } else {
            "discoveryctl check refused the input."
        };
        let _ = write!(stderr, "{sentence}\n{}", report.render_human());
    }
    ExitCode::from(exit)
}

/// Complete a command's report into the shared ctl envelope: `ok` agrees
/// with the exit code, `command` names the command, and `status` names what
/// happened.
fn envelope(command: &str, exit: u8, mut body: Value) -> Value {
    body["ok"] = json!(exit == 0);
    body["command"] = json!(command);
    body["status"] = json!(if exit == 0 {
        "complete"
    } else {
        report::failure_status(exit)
    });
    body["apiVersion"] = json!(CTL_REPORT_API_VERSION);
    body["kind"] = json!(CTL_REPORT_KIND);
    body
}

fn run(
    command: Command,
    declared: Option<DeclaredPosture>,
) -> Result<(String, Vec<Diagnostic>), String> {
    match command {
        Command::Init { directory } => {
            registry_rstack_dev::write_starter(&directory, &[
                ("origins.yaml", include_bytes!("../../../products/discovery/examples/starter/origins.yaml")),
                ("mappings/adult-status.yaml", include_bytes!("../../../products/discovery/examples/starter/mappings/adult-status.yaml")),
                ("service.yaml", include_bytes!("../../../products/discovery/examples/starter/service.yaml")),
                ("dev.yaml", include_bytes!("../../../products/discovery/examples/starter/dev.yaml")),
                ("dev-journeys.yaml", include_bytes!("../../../products/discovery/examples/starter/dev-journeys.yaml")),
            ]).map_err(|error| format!("discoveryctl init: {error:#}"))?;
            Ok((
                format!("Next: rstack dev start {}", directory.display()),
                vec![],
            ))
        }
        Command::Api(_) | Command::Connection { .. } => {
            unreachable!("API commands handle their output before report dispatch")
        }
        Command::RstackDev(_) => unreachable!("development runner handles its own output"),
        Command::Serve(_) => unreachable!("serve replaces the ctl process before report dispatch"),
        Command::Check { .. } => unreachable!("check reports through its own path"),
        Command::Package {
            project,
            output,
            revision,
            ..
        } => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "the Discovery package runtime could not start".to_owned())
            .and_then(|runtime| {
                runtime
                    .block_on(build::package_with_context(
                        &project,
                        &output,
                        declared.expect("package resolves posture"),
                        revision.as_deref(),
                    ))
                    .map(|package| {
                        let line = format!(
                            "packaged packageDigest={} catalogRevision={} mappingRevision={}",
                            package.package_digest,
                            package.index.catalog_revision,
                            package.index.mapping_revision
                        );
                        (line, package.posture_diagnostics)
                    })
                    .map_err(|error| error.to_string())
            }),
        Command::DspDataset { .. } => unreachable!("dataset reports through its own path"),
        Command::Build { .. } => Err(RETIRED_BUILD_ERROR.to_owned()),
    }
}

fn dataset_report(
    result: Result<FetchedDspDataset, BuildError>,
    format: OutputFormat,
    declared: DeclaredPosture,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> ExitCode {
    let (exit, written) = match result {
        Ok(dataset) => {
            let written = match format {
                OutputFormat::Json => {
                    let body = json!({"dataset": dataset, "diagnostics":[]});
                    report::write(&envelope("dsp-dataset", 0, body), Some(declared), stdout)
                }
                OutputFormat::Human => writeln!(
                    stdout,
                    "Verified dataset {} with {} distributions.",
                    json!(dataset.dataset_id),
                    dataset.distributions.len()
                ),
            };
            (0, written)
        }
        Err(error) => {
            let (exit, code, action) = match error {
                BuildError::DatasetRuntime => (
                    report::OPERATIONAL_FAILURE_EXIT,
                    "discovery.dataset.runtime",
                    "Check local resource limits and retry.",
                ),
                BuildError::Fetch => (
                    report::OPERATIONAL_FAILURE_EXIT,
                    "discovery.dataset.fetch",
                    "Check connector availability and the approved public URL.",
                ),
                _ => (
                    DOMAIN_REFUSAL_EXIT,
                    "discovery.dataset.refused",
                    "Check the dataset ID, public connector profile and declared posture.",
                ),
            };
            let diagnostic = Diagnostic::error(code, "", error.to_string(), action);
            let written = match format {
                OutputFormat::Json => {
                    let body = json!({"diagnostics":[diagnostic]});
                    report::write(&envelope("dsp-dataset", exit, body), Some(declared), stdout)
                }
                OutputFormat::Human => write!(stderr, "{}", diagnostic.render_human()),
            };
            (exit, written)
        }
    };
    if written.is_err() {
        return ExitCode::from(report::OPERATIONAL_FAILURE_EXIT);
    }
    ExitCode::from(exit)
}

const DISCOVERY: HelperSpec = HelperSpec {
    cli: "discoveryctl",
    binary: "discovery",
    component: "discovery",
    explicit_source: "--discovery-bin or DISCOVERY_BIN",
    managed_env: "RSTACK_DISCOVERY_BIN",
};

fn serve(args: ServeArgs, declared: DeclaredPosture, stderr: &mut dyn io::Write) -> ExitCode {
    let binary = match resolve_managed(DISCOVERY, args.discovery_bin.as_deref()) {
        Ok(Some(binary)) => binary,
        Ok(None) => args
            .discovery_bin
            .unwrap_or_else(|| PathBuf::from("discovery")),
        Err(error) => {
            let _ = writeln!(
                stderr,
                "discoveryctl serve could not select discovery: {error}"
            );
            return ExitCode::from(report::OPERATIONAL_FAILURE_EXIT);
        }
    };
    let mut command = ProcessCommand::new(binary);
    command.arg("--runtime-config").arg(args.runtime_config);
    command.args(["--posture", declared.posture.as_str()]);
    replace_with_service(command, "discovery", stderr)
}

#[cfg(unix)]
fn replace_with_service(
    mut command: ProcessCommand,
    name: &str,
    stderr: &mut dyn io::Write,
) -> ExitCode {
    use std::os::unix::process::CommandExt as _;

    let error = command.exec();
    let _ = writeln!(stderr, "discoveryctl serve could not start {name}: {error}");
    ExitCode::from(report::OPERATIONAL_FAILURE_EXIT)
}

#[cfg(not(unix))]
fn replace_with_service(
    mut command: ProcessCommand,
    name: &str,
    stderr: &mut dyn io::Write,
) -> ExitCode {
    match command.status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(report::OPERATIONAL_FAILURE_EXIT),
        ),
        Err(error) => {
            let _ = writeln!(stderr, "discoveryctl serve could not start {name}: {error}");
            ExitCode::from(report::OPERATIONAL_FAILURE_EXIT)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use tempfile::TempDir;

    use super::*;

    const FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/discovery/fixtures/project"
    );

    /// Run discoveryctl with `args` and return its exit code, standard
    /// output, and standard error.
    fn run_cli(args: &[&str]) -> (ExitCode, String, String) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(
            std::iter::once("discoveryctl").chain(args.iter().copied()),
            None,
            &mut stdout,
            &mut stderr,
        );
        (
            exit,
            String::from_utf8(stdout).expect("utf-8 output"),
            String::from_utf8(stderr).expect("utf-8 errors"),
        )
    }

    fn json(text: &str) -> Value {
        serde_json::from_str(text).expect("one JSON report")
    }

    fn assert_human_usage_error(args: &[&str]) {
        let (exit, stdout, stderr) = run_cli(args);
        assert_eq!(
            exit,
            ExitCode::from(report::USAGE_EXIT),
            "{args:?}: {stdout}{stderr}"
        );
        assert!(stdout.is_empty(), "{args:?}: {stdout}");
        assert!(
            stderr.starts_with(&format!("error[{USAGE_CODE}]")),
            "{args:?}: {stderr}"
        );
        assert!(!stderr.contains("\\u{a}"), "{args:?}: {stderr}");
    }

    fn assert_json_usage_error(args: &[&str]) {
        let (exit, stdout, stderr) = run_cli(args);
        assert_eq!(
            exit,
            ExitCode::from(report::USAGE_EXIT),
            "{args:?}: {stdout}{stderr}"
        );
        assert!(stderr.is_empty(), "{args:?}: {stderr}");
        let report = json(&stdout);
        assert_eq!(report["ok"], false, "{args:?}: {report}");
        assert_eq!(report["command"], "usage", "{args:?}: {report}");
        assert_eq!(report["status"], "usage-error", "{args:?}: {report}");
        assert_eq!(
            report["diagnostics"][0]["code"], USAGE_CODE,
            "{args:?}: {report}"
        );
    }

    /// A temporary directory named by its resolved path: the runtime loader
    /// refuses a path through a symbolic link, and macOS reaches its
    /// temporary directory through one.
    fn temporary() -> TempDir {
        let base = std::env::temp_dir()
            .canonicalize()
            .expect("the temporary directory resolves");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(base)
                .expect("temporary directory")
        }
        #[cfg(not(unix))]
        {
            TempDir::new_in(base).expect("temporary directory")
        }
    }

    /// A copy of the shipped fixture project with `edit` applied.
    fn fixture_copy(edit: impl FnOnce(&Path)) -> TempDir {
        let root = temporary();
        fs::copy(
            Path::new(FIXTURE).join("origins.yaml"),
            root.path().join("origins.yaml"),
        )
        .expect("origins");
        fs::create_dir(root.path().join("mappings")).expect("mappings");
        fs::copy(
            Path::new(FIXTURE).join("mappings/adult-status.yaml"),
            root.path().join("mappings/adult-status.yaml"),
        )
        .expect("mapping");
        edit(root.path());
        root
    }

    fn copy_runtime(root: &Path) {
        fs::copy(
            Path::new(FIXTURE).join("runtime.yaml"),
            root.join("runtime.yaml"),
        )
        .expect("runtime");
    }

    #[test]
    fn dataset_help_marks_the_experimental_command() {
        let help =
            Arguments::try_parse_from(["discoveryctl", "dsp-dataset", "--help"]).unwrap_err();
        assert!(help.to_string().contains("(experimental)"));
    }

    #[test]
    fn dataset_refusal_has_a_versioned_report_without_echoing_input() {
        let (exit, stdout, stderr) = run_cli(&[
            "dsp-dataset",
            "--root",
            "https://private.example",
            "--dsp-path",
            "/protocol",
            "--dataset-id",
            "..",
            "--format",
            "json",
        ]);
        assert_eq!(exit, ExitCode::from(1), "{stdout}{stderr}");
        assert!(stderr.is_empty());
        let report = json(&stdout);
        assert_eq!(report["command"], "dsp-dataset");
        assert_eq!(report["status"], "domain-refusal");
        assert_eq!(report["apiVersion"], CTL_REPORT_API_VERSION);
        assert_eq!(report["kind"], CTL_REPORT_KIND);
        assert!(report["version"].is_string());
        assert!(report.get("dataset").is_none());
        assert!(!stdout.contains("private.example"));
    }

    #[test]
    fn dataset_operational_failures_identify_where_to_recover() {
        for (failure, code) in [
            (BuildError::Fetch, "discovery.dataset.fetch"),
            (BuildError::DatasetRuntime, "discovery.dataset.runtime"),
        ] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let exit = dataset_report(
                Err(failure),
                OutputFormat::Json,
                declared_from(None, None).unwrap(),
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(exit, ExitCode::from(report::OPERATIONAL_FAILURE_EXIT));
            assert!(stderr.is_empty());
            let report: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(report["status"], "operational-failure");
            assert_eq!(report["diagnostics"][0]["code"], code);
        }
    }

    #[test]
    fn cfg_diag_1_a_clean_check_reports_json_in_the_ctl_envelope() {
        let fixture = fixture_copy(copy_runtime);
        let root = fixture.path().to_str().unwrap();
        let (exit, stdout, stderr) = run_cli(&["check", root, "--format", "json"]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stdout}{stderr}");
        assert!(stderr.is_empty(), "{stderr}");
        assert!(
            stdout.starts_with(
                "{\n  \"ok\": true,\n  \"command\": \"check\",\n  \"status\": \"complete\""
            ),
            "{stdout}"
        );
        let report = json(&stdout);
        assert_eq!(report["apiVersion"], CTL_REPORT_API_VERSION);
        assert_eq!(report["kind"], CTL_REPORT_KIND);
        assert_eq!(report["filesChecked"], 3);
        assert_eq!(report["errors"], 0);
        assert_eq!(report["warnings"], 0);
        assert_eq!(report["origins"], 1);
        assert_eq!(report["mappings"], 1);
        assert_eq!(report["diagnostics"], json!([]));
    }

    /// The registered example of the report format (CFG-SCHEMA-1) is this
    /// command's own output.
    #[test]
    fn cfg_schema_1_the_report_example_is_the_check_output() {
        let fixture = fixture_copy(copy_runtime);
        let root = fixture.path().to_str().unwrap();
        let example = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../products/discovery/fixtures/ctl-report/check.json"
        );
        let (exit, stdout, _) = run_cli(&["check", root, "--format", "json"]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stdout}");
        let committed = fs::read_to_string(example).expect("the report example");
        let sample: Value = serde_json::from_str(&committed).expect("the report example parses");
        let sample_version = sample["version"]
            .as_str()
            .filter(|version| !version.is_empty())
            .expect("the report example carries a displayed binary version");
        let actual_version = format!(
            "  \"version\": {},\n",
            serde_json::to_string(build_info::DISPLAY_VERSION).unwrap()
        );
        assert_eq!(stdout.matches(&actual_version).count(), 1, "{stdout}");
        let sample_version = format!(
            "  \"version\": {},\n",
            serde_json::to_string(sample_version).unwrap()
        );
        let normalized = stdout.replacen(&actual_version, &sample_version, 1);
        assert_eq!(
            committed, normalized,
            "regenerate it with `discoveryctl check \
             products/discovery/fixtures/project --format json`"
        );
    }

    #[test]
    fn cfg_diag_2_a_clean_check_prints_the_counts_and_the_summary() {
        let fixture = fixture_copy(copy_runtime);
        let root = fixture.path().to_str().unwrap();
        let (exit, stdout, stderr) = run_cli(&["check", root]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stdout}{stderr}");
        assert_eq!(
            stdout,
            "valid origins=1 mappings=1\n0 errors, 0 warnings in 3 files\n"
        );
        assert!(stderr.is_empty(), "{stderr}");
    }

    #[test]
    fn cfg_diag_2_a_refusal_prints_the_reader_diagnostics_unchanged_after_one_sentence() {
        let root = fixture_copy(|root| {
            fs::write(
                root.join("mappings/adult-status.yaml"),
                "apiVersion: id.registrystack.org/formats/discovery/evidence-mapping/v1\nkind: DiscoveryEvidenceMapping\nsurprise: true\n",
            )
            .unwrap();
        });
        let project = root.path().to_str().unwrap();
        let (exit, stdout, stderr) = run_cli(&["check", project]);
        assert_eq!(exit, ExitCode::from(1));
        assert!(stdout.is_empty(), "{stdout}");
        let inspected = inspect_project(root.path(), ProjectOptions::default());
        assert_eq!(
            stderr,
            format!(
                "discoveryctl check refused the input.\n{}",
                inspected.report.render_human()
            )
        );
        let mapping = root.path().join("mappings/adult-status.yaml");
        assert!(
            stderr.contains(&format!(
                "error[config.unknown-key] {}:3:1 /surprise",
                mapping.display()
            )),
            "{stderr}"
        );

        let (exit, stdout, _) = run_cli(&["check", project, "--format", "json"]);
        assert_eq!(exit, ExitCode::from(1));
        let report = json(&stdout);
        assert_eq!(report["ok"], false);
        assert_eq!(report["status"], "domain-refusal");
        assert_eq!(report["diagnostics"], inspected.report.to_json_value());
        let unknown = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|diagnostic| diagnostic["code"] == "config.unknown-key")
            .expect("the unknown key is reported");
        assert_eq!(unknown["path"], "/surprise");
        assert_eq!(unknown["source"]["line"], 3);
        assert_eq!(unknown["source"]["column"], 1);
        assert!(unknown["suggestedAction"].is_string());
    }

    #[test]
    fn project_check_acceptance_keeps_the_warning_and_allows_the_warning_gate() {
        let root = fixture_copy(|root| {
            fs::write(root.join("notes.yaml"), "title: Project notes\n").unwrap();
        });
        let args = [
            "check",
            root.path().to_str().unwrap(),
            "--format",
            "json",
            "--deny-warnings",
        ];
        let (exit, stdout, _) = run_cli(&args);
        assert_eq!(exit, ExitCode::from(1));
        let before = json(&stdout);
        let files_before_acceptance = before["filesChecked"].as_u64().unwrap();
        let warning = &before["diagnostics"][0];
        let acceptance = serde_json::json!({
            "apiVersion": registry_platform_yaml::CHECK_ACCEPTANCES_API_VERSION,
            "kind": registry_platform_yaml::CHECK_ACCEPTANCES_KIND,
            "acceptances": [{"code":warning["code"], "scope":warning["scope"], "reason":"Project notes are intentionally kept beside the origins."}]
        });
        fs::write(
            root.path().join("check-acceptances.yaml"),
            serde_json::to_vec(&acceptance).unwrap(),
        )
        .unwrap();
        let (exit, stdout, stderr) = run_cli(&args);
        assert_eq!(exit, ExitCode::SUCCESS, "{stdout}{stderr}");
        let after = json(&stdout);
        assert_eq!(
            after["filesChecked"],
            serde_json::json!(files_before_acceptance + 1)
        );
        assert_eq!(after["warnings"], 0);
        assert_eq!(after["diagnostics"].as_array().unwrap().len(), 1);
        assert_eq!(after["diagnostics"][0]["severity"], "warning");
        assert_eq!(
            after["diagnostics"][0]["acceptedReason"],
            "Project notes are intentionally kept beside the origins."
        );
    }

    #[test]
    fn project_acceptance_is_retained_when_an_explicit_runtime_refuses() {
        let root = fixture_copy(|root| {
            fs::write(root.join("notes.yaml"), "title: Project notes\n").unwrap();
        });
        let deployment = root.path().join("deployment");
        fs::create_dir(&deployment).unwrap();
        let runtime = deployment.join("runtime.yaml");
        let source = fs::read_to_string(Path::new(FIXTURE).join("runtime.yaml")).unwrap();
        let source = format!("{source}unknownMember: true\n");
        fs::write(&runtime, source).unwrap();
        fs::write(
            root.path().join("check-acceptances.yaml"),
            serde_json::to_vec(&serde_json::json!({
                "apiVersion": registry_platform_yaml::CHECK_ACCEPTANCES_API_VERSION,
                "kind": registry_platform_yaml::CHECK_ACCEPTANCES_KIND,
                "acceptances": [{
                    "code": "discovery.project.unread-file",
                    "scope": {"file": "notes.yaml", "path": ""},
                    "reason": "Project notes are intentionally kept beside the origins."
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        let (exit, stdout, stderr) = run_cli(&[
            "check",
            root.path().to_str().unwrap(),
            "--runtime-config",
            runtime.to_str().unwrap(),
            "--format",
            "json",
            "--deny-warnings",
        ]);
        assert_eq!(exit, ExitCode::from(1), "{stdout}{stderr}");
        let report = json(&stdout);
        assert_eq!(report["errors"], 1);
        assert_eq!(report["warnings"], 0);
        assert_eq!(report["diagnostics"].as_array().unwrap().len(), 2);
        let accepted = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|diagnostic| diagnostic["code"] == "discovery.project.unread-file")
            .expect("the accepted project warning remains beside the runtime error");
        assert_eq!(
            accepted["acceptedReason"],
            "Project notes are intentionally kept beside the origins."
        );
    }

    #[test]
    fn cfg_diag_4_deny_warnings_turns_a_warning_into_exit_one() {
        let root = fixture_copy(|root| {
            fs::write(root.join("notes.yaml"), "title: notes\n").unwrap();
        });
        let project = root.path().to_str().unwrap();
        let (exit, stdout, stderr) = run_cli(&["check", project]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stderr}");
        assert!(
            stdout.contains("warning[discovery.project.unread-file]"),
            "{stdout}"
        );
        assert!(
            stdout.ends_with("0 errors, 1 warning in 3 files\n"),
            "{stdout}"
        );

        let (exit, _, stderr) = run_cli(&["check", project, "--deny-warnings"]);
        assert_eq!(exit, ExitCode::from(1));
        assert!(
            stderr.starts_with("discoveryctl check refused the input.\nwarning["),
            "{stderr}"
        );
    }

    #[test]
    fn cfg_diag_4_an_unreadable_input_exits_three() {
        let root = temporary();
        let absent = root.path().join("absent");
        let absent = absent.to_str().unwrap();
        let (exit, stdout, _) = run_cli(&["check", absent, "--format", "json"]);
        assert_eq!(exit, ExitCode::from(3));
        let report = json(&stdout);
        assert_eq!(report["ok"], false);
        assert_eq!(report["status"], "operational-failure");

        let (exit, _, stderr) = run_cli(&["check", "--runtime-config", absent]);
        assert_eq!(exit, ExitCode::from(3));
        assert!(
            stderr.starts_with("discoveryctl check could not read all of its input.\n"),
            "{stderr}"
        );
    }

    #[test]
    fn cfg_diag_4_a_usage_error_exits_two_in_both_formats() {
        let (exit, stdout, stderr) = run_cli(&["check"]);
        assert_eq!(exit, ExitCode::from(2));
        assert!(stdout.is_empty(), "{stdout}");
        assert!(
            stderr.starts_with(&format!("error[{USAGE_CODE}]")),
            "{stderr}"
        );
        assert!(stderr.contains(USAGE_ACTION), "{stderr}");
        assert!(stderr.contains("\n\nUsage: discoveryctl "), "{stderr}");
        assert!(!stderr.contains("\\u{a}"), "{stderr}");

        let (exit, stdout, stderr) = run_cli(&["check", "--format", "json"]);
        assert_eq!(exit, ExitCode::from(2));
        assert!(stderr.is_empty(), "{stderr}");
        let report = json(&stdout);
        assert_eq!(report["ok"], false);
        assert_eq!(report["command"], "usage");
        assert_eq!(report["status"], "usage-error");
        assert_eq!(report["diagnostics"][0]["code"], USAGE_CODE);

        let (exit, stdout, _) = run_cli(&["--help"]);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(stdout.contains("check"), "{stdout}");
    }

    #[test]
    fn check_help_names_the_discovery_invocation_that_exists() {
        // The `discovery` binary has no subcommands: it serves one index
        // from the file named by `--runtime-config`.
        let (exit, stdout, stderr) = run_cli(&["check", "--help"]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stderr}");
        assert!(!stdout.contains("discovery serve"), "{stdout}");
        assert!(
            stdout.contains("exactly as `discovery --runtime-config` parses it at startup"),
            "{stdout}"
        );
    }

    #[test]
    fn cfg_check_1_the_runtime_file_checks_on_its_own_and_with_the_project() {
        let fixture = fixture_copy(copy_runtime);
        let root = fixture.path().to_str().unwrap();
        let runtime = fixture.path().join("runtime.yaml");
        let runtime = runtime.to_str().unwrap();
        let (exit, stdout, stderr) =
            run_cli(&["check", "--runtime-config", runtime, "--format", "json"]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stdout}{stderr}");
        let report = json(&stdout);
        assert_eq!(report["filesChecked"], 1);
        assert!(report.get("origins").is_none());

        let (exit, stdout, stderr) = run_cli(&[
            "check",
            root,
            "--runtime-config",
            runtime,
            "--format",
            "json",
        ]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stdout}{stderr}");
        assert_eq!(json(&stdout)["filesChecked"], 4);
    }

    #[test]
    fn cfg_diag_2_a_refused_runtime_file_prints_its_diagnostic_and_exits_one() {
        let fixture = fixture_copy(copy_runtime);
        let runtime = fixture.path().join("runtime.yaml");
        let runtime = runtime.to_str().unwrap();
        let (exit, stdout, stderr) = run_cli(&["check", "--runtime-config", runtime]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stderr}");
        assert!(
            stdout.ends_with("0 errors, 0 warnings in 1 file\n"),
            "{stdout}"
        );

        let directory = temporary();
        let path = directory.path().join("runtime.yaml");
        fs::write(&path, b"unknownMember: true\n").unwrap();
        let path = path.to_str().unwrap();
        let (exit, stdout, stderr) = run_cli(&["check", "--runtime-config", path]);
        assert_eq!(exit, ExitCode::from(1));
        assert!(stdout.is_empty(), "{stdout}");
        assert!(stderr.contains(path), "{stderr}");
        assert!(stderr.contains("next:"), "{stderr}");

        let (exit, stdout, _) = run_cli(&["check", "--runtime-config", path, "--format", "json"]);
        assert_eq!(exit, ExitCode::from(1));
        let report = json(&stdout);
        assert_eq!(report["status"], "domain-refusal");
        assert_eq!(report["ok"], false);
        assert!(!report["diagnostics"].as_array().unwrap().is_empty());
    }

    #[test]
    fn runtime_config_check_reports_package_posture() {
        use registry_discovery::{
            canonical_index_bytes, catalog_revision, package_limits, INDEX_FILE, PACKAGE_COMMAND,
        };

        let root = fixture_copy(copy_runtime);
        let runtime = root.path().join("runtime.yaml");
        let package = root.path().join("package");
        let text = fs::read_to_string(&runtime)
            .unwrap()
            .replace("/srv/registry-discovery/package", package.to_str().unwrap());
        fs::write(&runtime, text).unwrap();

        let mut index =
            registry_discovery::load_index(&Path::new(FIXTURE).join(INDEX_FILE)).unwrap();
        index.origins[0].catalog_url = "http://127.0.0.1/catalog.jsonld".into();
        index.services[0].origin_url = index.origins[0].catalog_url.clone();
        index.catalog_revision = catalog_revision(&index.services).unwrap();
        let files = std::collections::BTreeMap::from([(
            INDEX_FILE.to_owned(),
            canonical_index_bytes(&index).unwrap(),
        )]);
        registry_platform_config::write_package(
            &package,
            &files,
            None,
            &package_limits(),
            PACKAGE_COMMAND,
        )
        .unwrap();

        let production = registry_platform_config::declared_from(Some("production"), None).unwrap();
        let result = registry_discovery::check_runtime_with_package(&runtime, false, production);
        assert_eq!(result.diagnostics.len(), 2, "{:?}", result.diagnostics);

        for (posture, code) in [("production", 1), ("development", 0)] {
            let (exit, stdout, stderr) = run_cli(&[
                "check",
                "--runtime-config",
                runtime.to_str().unwrap(),
                "--posture",
                posture,
                "--deny-warnings",
                "--format",
                "json",
            ]);
            assert_eq!(exit, ExitCode::from(code), "{stdout}{stderr}");
            let report = json(&stdout);
            let diagnostics = report["diagnostics"].as_array().unwrap();
            assert_eq!(diagnostics.len(), 2, "{report}");
            let severity = if posture == "production" {
                "error"
            } else {
                "warning"
            };
            for (finding, pointer) in diagnostics
                .iter()
                .zip(["/origins/0/catalogUrl", "/services/0/originUrl"])
            {
                assert_eq!(finding["code"], "discovery.posture.loopback-catalog-url");
                assert_eq!(finding["path"], pointer);
                assert_eq!(finding["severity"], severity);
            }
        }

        let (exit, stdout, stderr) = run_cli(&[
            "check",
            "--runtime-config",
            runtime.to_str().unwrap(),
            "--posture",
            "development",
        ]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stdout}{stderr}");
        let index = package.join(INDEX_FILE);
        let warning = |pointer: &str| {
            format!(
                "warning[discovery.posture.loopback-catalog-url] {} {pointer}\n  \
                 The index advertises an address on the reader's own machine; production refuses it\n  \
                 next: Publish HTTPS URLs on non-loopback hosts.\n",
                index.display()
            )
        };
        assert!(
            stdout.contains(&warning("/origins/0/catalogUrl"))
                && stdout.contains(&warning("/services/0/originUrl"))
                && stdout.ends_with("0 errors, 2 warnings in 1 file\n"),
            "{stdout}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn runtime_config_check_reports_a_package_root_lookup_error_as_unavailable() {
        use std::os::unix::fs::symlink;
        let root = fixture_copy(copy_runtime);
        let runtime = root.path().join("runtime.yaml");
        let package = root.path().join("package");
        symlink(&package, &package).unwrap();
        assert!(package.try_exists().is_err());
        let text = fs::read_to_string(&runtime)
            .unwrap()
            .replace("/srv/registry-discovery/package", package.to_str().unwrap());
        fs::write(&runtime, text).unwrap();

        let (exit, stdout, stderr) = run_cli(&[
            "check",
            "--runtime-config",
            runtime.to_str().unwrap(),
            "--format",
            "json",
        ]);
        assert_eq!(
            exit,
            ExitCode::from(report::OPERATIONAL_FAILURE_EXIT),
            "{stdout}{stderr}"
        );
        let report = json(&stdout);
        assert_eq!(
            report["diagnostics"][0]["code"],
            "discovery.runtime.package-refused"
        );
        assert_eq!(report["diagnostics"][0]["path"], "/package/root");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn runtime_config_check_reports_an_unreadable_package_as_unavailable() {
        let root = fixture_copy(copy_runtime);
        let runtime = root.path().join("runtime.yaml");
        let mut package = root.path().join("package");
        // Keep the root just below PATH_MAX so appending SHA256SUMS
        // fails even for a privileged process.
        #[cfg(target_os = "linux")]
        const ROOT_LENGTH: usize = 4096 - 6;
        #[cfg(target_os = "macos")]
        const ROOT_LENGTH: usize = 1024 - 6;
        while package.as_os_str().len() < ROOT_LENGTH {
            let remaining = ROOT_LENGTH - package.as_os_str().len() - 1;
            package.push("x".repeat(remaining.min(200)));
        }
        fs::create_dir_all(&package).unwrap();
        assert!(package.is_dir());
        assert_ne!(
            fs::symlink_metadata(package.join("SHA256SUMS"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        let text = fs::read_to_string(&runtime)
            .unwrap()
            .replace("/srv/registry-discovery/package", package.to_str().unwrap());
        fs::write(&runtime, text).unwrap();

        let (exit, stdout, stderr) = run_cli(&[
            "check",
            "--runtime-config",
            runtime.to_str().unwrap(),
            "--format",
            "json",
        ]);
        assert_eq!(
            exit,
            ExitCode::from(report::OPERATIONAL_FAILURE_EXIT),
            "{stdout}{stderr}"
        );
        let report = json(&stdout);
        assert_eq!(report["status"], "operational-failure");
        assert_eq!(
            report["diagnostics"][0]["code"],
            "discovery.runtime.package-refused"
        );
    }

    #[test]
    fn cfg_check_1_the_index_checks_on_its_own_in_both_formats() {
        let index = Path::new(FIXTURE).join("discovery-index.json");
        let index = index.to_str().unwrap();
        let (exit, stdout, stderr) = run_cli(&["check", "--index", index, "--format", "json"]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stdout}{stderr}");
        let report = json(&stdout);
        assert_eq!(report["filesChecked"], 1);
        assert_eq!(report["index"]["services"], 1);
        assert_eq!(report["index"]["mappings"], 1);

        let (exit, stdout, stderr) = run_cli(&["check", "--index", index]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stderr}");
        assert!(
            stdout
                .starts_with("valid index origins=1 services=1 mappings=1 catalogRevision=sha256:"),
            "{stdout}"
        );
        assert!(
            stdout.ends_with("0 errors, 0 warnings in 1 file\n"),
            "{stdout}"
        );
    }

    #[test]
    fn cfg_diag_2_a_refused_index_prints_its_diagnostic_and_exits_one() {
        let directory = temporary();
        let path = directory.path().join("discovery-index.json");
        fs::write(&path, b"{}").unwrap();
        let path = path.to_str().unwrap();
        let (exit, stdout, stderr) = run_cli(&["check", "--index", path]);
        assert_eq!(exit, ExitCode::from(1));
        assert!(stdout.is_empty(), "{stdout}");
        assert!(
            stderr.starts_with(&format!(
                "discoveryctl check refused the input.\nerror[discovery.index.invalid] {path}"
            )),
            "{stderr}"
        );
        assert!(
            stderr.contains("next: Rebuild the index with `discoveryctl package`"),
            "{stderr}"
        );

        let (exit, stdout, _) = run_cli(&["check", "--index", path, "--format", "json"]);
        assert_eq!(exit, ExitCode::from(1));
        let report = json(&stdout);
        assert_eq!(report["status"], "domain-refusal");
        assert_eq!(report["diagnostics"][0]["code"], "discovery.index.invalid");
        assert!(report.get("index").is_none());
    }

    #[test]
    fn cfg_cli_1_check_accepts_all_seven_nonempty_input_combinations() {
        let fixture = fixture_copy(copy_runtime);
        let root = fixture.path().to_str().unwrap();
        let runtime = fixture.path().join("runtime.yaml");
        let runtime = runtime.to_str().unwrap();
        let index = Path::new(FIXTURE).join("discovery-index.json");
        let index = index.to_str().unwrap();

        let cases: &[(&[&str], u64, bool, bool)] = &[
            (&["check", root, "--format", "json"], 3, true, false),
            (
                &["check", "--runtime-config", runtime, "--format", "json"],
                1,
                false,
                false,
            ),
            (
                &["check", "--index", index, "--format", "json"],
                1,
                false,
                true,
            ),
            (
                &[
                    "check",
                    root,
                    "--runtime-config",
                    runtime,
                    "--format",
                    "json",
                ],
                4,
                true,
                false,
            ),
            (
                &["check", root, "--index", index, "--format", "json"],
                4,
                true,
                true,
            ),
            (
                &[
                    "check",
                    "--runtime-config",
                    runtime,
                    "--index",
                    index,
                    "--format",
                    "json",
                ],
                2,
                false,
                true,
            ),
            (
                &[
                    "check",
                    root,
                    "--runtime-config",
                    runtime,
                    "--index",
                    index,
                    "--format",
                    "json",
                ],
                5,
                true,
                true,
            ),
            // Trailing PROJECT after flags and --environment with PROJECT stay valid.
            (
                &[
                    "check",
                    "--runtime-config",
                    runtime,
                    root,
                    "--format",
                    "json",
                ],
                4,
                true,
                false,
            ),
            (
                &["check", root, "--environment", "--format", "json"],
                3,
                true,
                false,
            ),
        ];

        for (args, expected_files, expects_project, expects_index) in cases {
            let (exit, stdout, stderr) = run_cli(args);
            assert_eq!(exit, ExitCode::SUCCESS, "{args:?}: {stdout}{stderr}");
            assert!(stderr.is_empty(), "{args:?}: {stderr}");
            let report = json(&stdout);
            assert_eq!(report["ok"], true, "{args:?}: {report}");
            assert_eq!(report["status"], "complete", "{args:?}: {report}");
            assert_eq!(
                report["filesChecked"], *expected_files,
                "{args:?}: {report}"
            );
            assert_eq!(
                report.get("origins").is_some(),
                *expects_project,
                "{args:?}"
            );
            assert_eq!(report.get("index").is_some(), *expects_index, "{args:?}");
        }
    }

    #[test]
    fn cfg_cli_1_retired_project_flag_and_invalid_forms_exit_two_before_file_access() {
        let root = temporary();
        let absent = root.path().join("absent");
        let absent = absent.to_str().unwrap();
        let output = root.path().join("package");
        let output_str = output.to_str().unwrap();

        let json_cases: &[&[&str]] = &[
            &["check", "--format", "json"],
            &["check", "--project", absent, "--format", "json"],
            &[
                "check",
                "--project",
                absent,
                "--runtime-config",
                absent,
                "--format",
                "json",
            ],
            &[
                "package",
                "--project",
                absent,
                "--output",
                output_str,
                "--format",
                "json",
            ],
            &["package", "--output", output_str, "--format", "json"],
            &["package", absent, "--format", "json"],
        ];

        for args in json_cases {
            assert_json_usage_error(args);
        }

        for args in [
            &["check", "--project", absent][..],
            &["package", "--project", absent, "--output", output_str][..],
            &["package", absent][..],
        ] {
            assert_human_usage_error(args);
        }
        assert!(!output.exists());

        assert!(Arguments::try_parse_from([
            "discoveryctl",
            "package",
            "--output",
            "package",
            "project",
        ])
        .is_ok());
    }

    #[test]
    fn cfg_cli_4_help_explains_runtime_config_check_and_ready() {
        let (exit, root_help, stderr) = run_cli(&["--help"]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stderr}");
        assert!(stderr.is_empty(), "{stderr}");
        for needle in [
            "no activation step",
            "check --runtime-config",
            "resolved and the package directory is present on disk",
            "/ready",
            "declared posture",
            "does not report a package digest",
        ] {
            assert!(
                root_help.contains(needle),
                "expected `{needle}` in root --help:\n{root_help}"
            );
        }
        assert!(
            !root_help.contains("and verify the configured package on disk"),
            "root --help must qualify that package verification runs only when resolved and present:\n{root_help}"
        );

        let (exit, check_help, stderr) = run_cli(&["check", "--help"]);
        assert_eq!(exit, ExitCode::SUCCESS, "{stderr}");
        assert!(stderr.is_empty(), "{stderr}");
        for needle in [
            "check --runtime-config",
            "package digest",
            "/ready",
            "declared posture",
        ] {
            assert!(
                check_help.contains(needle),
                "expected `{needle}` in check --help:\n{check_help}"
            );
        }
    }

    #[test]
    fn cfg_cli_4_top_level_version_accepts_valid_format_and_preserves_subcommand_scoping() {
        let expected = format!("discoveryctl {}\n", build_info::DISPLAY_VERSION);

        // `--format` stays scoped to the subcommands that already declare it.
        assert!(
            command()
                .get_arguments()
                .all(|arg| arg.get_long() != Some("format")),
            "root command must not expose a global --format option"
        );

        let valid_version_cases: [&[&str]; 10] = [
            &["--version"],
            &["-V"],
            &["--format", "json", "--version"],
            &["--format=json", "--version"],
            &["--format", "human", "--version"],
            &["--format=human", "--version"],
            &["--format", "json", "-V"],
            &["--format=json", "-V"],
            &["--format", "human", "-V"],
            &["--format=human", "-V"],
        ];
        for args in valid_version_cases {
            let (exit, stdout, stderr) = run_cli(args);
            assert_eq!(exit, ExitCode::SUCCESS, "{args:?}: {stdout}{stderr}");
            assert!(stderr.is_empty(), "{args:?}: {stderr}");
            assert_eq!(stdout, expected, "{args:?}");
        }

        let fixture = fixture_copy(copy_runtime);
        let root = fixture.path().to_str().unwrap();
        let output = fixture.path().join("package");
        let output_str = output.to_str().unwrap();

        let human_usage_cases: [&[&str]; 9] = [
            &["--format", "yaml", "--version"],
            &["--format=yaml", "--version"],
            &["--format", "--version"],
            &["--unknown", "--version"],
            &["--", "--version"],
            &["--format", "human", "--version", "--"],
            &["--format", "human", "check", root],
            &["--format=human", "check", root],
            &["check", "--runtime-config", "--version"],
        ];
        for args in human_usage_cases {
            assert_human_usage_error(args);
        }

        let json_usage_cases: [&[&str]; 13] = [
            &["--unknown", "--format", "json", "--version"],
            &["--format", "json", "--unknown", "--version"],
            &["--format", "json", "--version", "--unknown"],
            &["--format", "json", "--version", "--"],
            &["--format=json", "-V", "--"],
            &["--format", "json", "--format", "json", "--version"],
            &["--format", "json", "--", "--version"],
            &["--format", "json"],
            &["--format=json"],
            &["--format", "json", "check", root],
            &["--format=json", "check", root],
            &["--format", "json", "package", root, "--output", output_str],
            &["check", "--format", "json", "--version"],
        ];
        for args in json_usage_cases {
            assert_json_usage_error(args);
        }
        assert!(!output.exists());

        // Arguments after `--` on `check` stay positional paths, never a version flag.
        let (exit, stdout, stderr) = run_cli(&["check", "--", "--version"]);
        assert_eq!(
            exit,
            ExitCode::from(report::OPERATIONAL_FAILURE_EXIT),
            "{stdout}{stderr}"
        );
        assert!(stdout.is_empty(), "{stdout}");
        assert!(
            stderr.starts_with("discoveryctl check could not read all of its input.\n"),
            "{stderr}"
        );
    }

    #[test]
    fn top_level_version_normalization_matches_exact_argv_shapes_only() {
        let os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();

        for version in ["--version", "-V"] {
            for format in ["human", "json"] {
                assert_eq!(
                    normalize_top_level_version_args(os(&[
                        "discoveryctl",
                        "--format",
                        format,
                        version,
                    ])),
                    os(&["discoveryctl", version])
                );
                let equals = format!("--format={format}");
                assert_eq!(
                    normalize_top_level_version_args(os(&["discoveryctl", &equals, version])),
                    os(&["discoveryctl", version])
                );
            }
        }

        let unchanged: [&[&str]; 8] = [
            &[],
            &["discoveryctl", "--version"],
            &["discoveryctl", "--version", "--format", "json"],
            &["discoveryctl", "--format", "JSON", "--version"],
            &["discoveryctl", "--format=yaml", "--version"],
            &["discoveryctl", "--format", "json", "--version", "--"],
            &["discoveryctl", "--format", "json", "--unknown", "--version"],
            &["discoveryctl", "check", "--format", "json", "--version"],
        ];
        for args in unchanged {
            let original = os(args);
            assert_eq!(
                normalize_top_level_version_args(original.clone()),
                original,
                "{args:?}"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;

            let non_utf8 = vec![
                OsString::from("discoveryctl"),
                OsString::from("--format"),
                OsString::from_vec(b"json\xff".to_vec()),
                OsString::from("--version"),
            ];
            assert_eq!(normalize_top_level_version_args(non_utf8.clone()), non_utf8);
        }
    }

    #[test]
    fn retired_build_refusal_names_discoveryctl_package() {
        let arguments = Arguments::try_parse_from([
            "discoveryctl",
            "build",
            "--project",
            "project",
            "--output",
            "discovery-index.json",
        ])
        .expect("the retired command reaches its migration refusal");
        let message = run(arguments.command, None).unwrap_err();
        assert!(message.contains("discoveryctl package"), "{message}");

        assert!(Arguments::try_parse_from([
            "discoveryctl",
            "package",
            "project",
            "--output",
            "package",
        ])
        .is_ok());
        assert!(Arguments::try_parse_from([
            "discoveryctl",
            "dsp-dataset",
            "--root",
            "https://connector.example",
            "--dsp-path",
            "/protocol",
            "--dataset-id",
            "urn:example:ds:1",
        ])
        .is_ok());
    }
}
