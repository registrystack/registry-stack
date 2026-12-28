// SPDX-License-Identifier: Apache-2.0

//! `schedulingctl`, the Registry Scheduling authoring and local operator
//! tooling: `init` writes a complete starter project, `check` reads and
//! checks every project file offline, and with `--runtime-config` the
//! runtime file too, `test` replays every fixture offline, `explain`
//! publishes what the runtime would serve, `package` writes the deployment
//! identity the runtime verifies, `provision` creates the roles and the
//! database the runtime file names, `plan`, `apply`, and `status` activate a
//! verified package on a deployment's database and report its activation
//! ledger, `records apply` performs the one attributable operator write of a
//! deployment's live environment records, and `intents` reads the delivery
//! intents a deployment's dispatcher has stopped carrying.

pub mod activation;
mod identity_facts;
pub mod intents;
mod project;
mod provision;
pub mod records;
mod report;
mod templates;

use anyhow::Result;
use clap::{ArgGroup, Args, CommandFactory, Parser, Subcommand, ValueEnum};
use registry_platform_audit::AuditUnavailable;
use registry_platform_config::DeclaredPosture;
use registry_platform_yaml::{Diagnostic, Report};
use registry_rstack_dev::selected_binary::{resolve_managed, HelperSpec};
use registry_scheduling::config::RuntimeConfigError;
use registry_scheduling::hooks::HookActivationError;
use registry_scheduling::runtime::RuntimeError;
use registry_scheduling::store::StoreError;
use registry_scheduling_core::AUTHORED_POLICY_FILE;
use serde_json::{json, Value};
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::PathBuf;
use std::process::{Command as ProcessCommand, ExitCode};

#[derive(Debug, Parser)]
#[command(
    name = "schedulingctl",
    version = registry_platform_buildinfo::DISPLAY_VERSION,
    about = "Registry Scheduling authoring and local operator tooling"
)]
struct Cli {
    /// Emit the selected command's report in this format.
    #[arg(long, value_enum, global = true, default_value_t)]
    format: OutputFormat,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    #[command(name = registry_rstack_dev::COMMAND, hide = true)]
    RstackDev(registry_rstack_dev::Args),
    /// Send one raw HTTP request using a saved Scheduling connection.
    Api(Box<registry_cli_api::ApiArgs>),
    /// Manage named Scheduling API connections.
    Connection {
        #[command(subcommand)]
        command: registry_cli_api::ConnectionCommand,
    },
    /// Run the production Scheduling service with the selected runtime.
    Serve(ServeArgs),
    /// Create a complete Registry Scheduling authoring project in a new directory.
    Init(InitArgs),
    /// Check a project and, with --runtime-config, a runtime file, offline, and
    /// print effective defaults.
    Check(CheckArgs),
    /// Run every fixture's replay cases offline.
    Test(TestArgs),
    /// Explain the checked policy offline: what the runtime would publish.
    Explain(ProjectArgs),
    /// Write the checked policy into a new package directory the runtime verifies.
    Package(PackageArgs),
    /// Report what `apply` would do to a deployment's database, writing nothing.
    Plan(ActivationArgs),
    /// Create the roles and the database the runtime file names, or print the SQL.
    Provision(registry_platform_provision::ProvisionArgs),
    /// Activate the verified package on a deployment's database.
    Apply(ApplyArgs),
    /// Report the active package and the activation ledger of a deployment's database.
    Status(ActivationArgs),
    /// Apply the live environment records of a deployment.
    Records(RecordsArgs),
    /// List delivery intents a deployment's dispatcher has stopped carrying.
    Intents(IntentsArgs),
    /// Generate artifacts derived from Scheduling's runtime configuration.
    Generate(GenerateArgs),
}

#[derive(Debug, Args)]
struct ServeArgs {
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    /// Runtime configuration file passed unchanged to the Scheduling runtime.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    /// Scheduling runtime executable for an unmanaged installation.
    #[arg(long, hide = true, env = "SCHEDULING_BIN", value_name = "BINARY")]
    scheduling_bin: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// New directory for the authored scheduling project.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,
    /// Project template: standalone-exact-time, standalone-arrival-window, or resource-reservations.
    #[arg(long, value_name = "NAME")]
    template: String,
}

#[derive(Debug, Args)]
struct CheckArgs {
    /// Check under the production posture.
    #[arg(long)]
    production: bool,
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    /// Authored scheduling project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,
    /// Exit 1 when a warning is reported.
    /// Development posture listings do not count.
    #[arg(long)]
    deny_warnings: bool,
    /// Runtime configuration file.
    #[arg(long, value_name = "FILE")]
    runtime_config: Option<PathBuf>,
    /// Fill `${NAME}` expressions in the runtime file from the process
    /// environment and check the values they produce. Without it, each
    /// expression is checked by syntax and position only.
    #[arg(long, requires = "runtime_config")]
    environment: bool,
}

#[derive(Debug, Args)]
struct ProjectArgs {
    /// Authored scheduling project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,
}

#[derive(Debug, Args)]
struct TestArgs {
    /// Authored scheduling project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,
    #[arg(
        long,
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("package_output").required(true).multiple(false).args(["output", "dry_run"])))]
struct PackageArgs {
    /// Authored scheduling project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,
    /// New directory for the verified package. Required unless --dry-run.
    #[arg(long, value_name = "DIRECTORY")]
    output: Option<PathBuf>,
    /// Report the same packageDigest and files a package would produce, without writing one.
    #[arg(long)]
    dry_run: bool,
    /// Free-text revision recorded in the package's REVISION file and covered by its digest.
    #[arg(long, value_name = "TEXT")]
    revision: Option<String>,
}

#[derive(Debug, Args)]
struct ActivationArgs {
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    /// Runtime configuration file.
    #[arg(long, value_name = "FILE")]
    runtime_config: PathBuf,
}

#[derive(Debug, Args)]
struct ApplyArgs {
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    /// Runtime configuration file.
    #[arg(long, value_name = "FILE")]
    runtime_config: PathBuf,
    /// Change or ticket record identifier, such as OPS-1042 (1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit). Recorded only as an activation-scoped keyed hash.
    #[arg(long, value_name = "REFERENCE", value_parser = activation::parse_operator_reference)]
    operator_reference: Option<String>,
    /// Reference to a backup taken before this apply; repeatable.
    #[arg(long = "backup", value_name = "REFERENCE", value_parser = activation::parse_backup_reference)]
    backups: Vec<String>,
}

#[derive(Debug, Args)]
struct RecordsArgs {
    #[command(subcommand)]
    command: RecordsCommand,
}

#[derive(Debug, Subcommand)]
enum RecordsCommand {
    /// Replace the deployment's environment records in one attributable write.
    Apply(RecordsApplyArgs),
}

#[derive(Debug, Args)]
struct RecordsApplyArgs {
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    /// Runtime configuration file.
    #[arg(long = "runtime-config", value_name = "FILE")]
    config: PathBuf,
    /// Environment records document: locations, pools, and exceptions.
    #[arg(value_name = "RECORDS")]
    records: PathBuf,
}

#[derive(Debug, Args)]
struct IntentsArgs {
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    /// Runtime configuration file.
    #[arg(long = "runtime-config", value_name = "FILE")]
    config: PathBuf,
    /// Most intents to list, from 1 through 200.
    #[arg(
        long,
        default_value_t = 50,
        value_parser = clap::value_parser!(i64).range(1..=registry_scheduling::store::MAXIMUM_UNDELIVERED_INTENTS_LIMIT)
    )]
    limit: i64,
}

#[derive(Debug, Args)]
struct GenerateArgs {
    #[command(subcommand)]
    command: GenerateCommand,
}

#[derive(Debug, Subcommand)]
enum GenerateCommand {
    /// Write the identity facts this Scheduling deployment states for one issuer entry.
    IdentityFacts(GenerateIdentityFactsArgs),
}

#[derive(Debug, Args)]
struct GenerateIdentityFactsArgs {
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    /// Runtime configuration file.
    #[arg(long = "runtime-config", value_name = "FILE")]
    runtime_config: PathBuf,
    /// The id under authentication.oidc.issuers to describe; optional when one entry is configured.
    #[arg(long, value_name = "ISSUER_ID")]
    issuer: Option<String>,
    /// New YAML file to write; refuses to overwrite an existing file.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum OutputFormat {
    #[default]
    Human,
    Json,
}

use report::{DOMAIN_REFUSAL_EXIT, OPERATIONAL_FAILURE_EXIT, USAGE_EXIT};

pub fn main_entry() -> ExitCode {
    registry_cli_report::install_panic_hook(
        registry_cli_report::Identity {
            binary: "schedulingctl",
            api_version: registry_scheduling_core::SCHEDULING_CTL_REPORT_API_VERSION,
            kind: registry_scheduling_core::SCHEDULING_CTL_REPORT_KIND,
            version: registry_platform_buildinfo::DISPLAY_VERSION,
        },
        registry_cli_report::json_requested(std::env::args_os()),
    );
    main_entry_from(
        std::env::args_os(),
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    )
}

fn main_entry_from<I, T>(
    args: I,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let posture_environment = std::env::var_os(registry_platform_config::POSTURE_ENV);
    main_entry_with_posture_environment(args, stdout, stderr, posture_environment.as_deref())
}

fn main_entry_with_posture_environment<I, T>(
    args: I,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
    posture_environment: Option<&OsStr>,
) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let args = args.into_iter().map(Into::into).collect::<Vec<_>>();
    let format_requested = args
        .iter()
        .any(|arg| arg == OsStr::new("--format") || arg.to_string_lossy().starts_with("--format="));
    let machine_mode = args
        .windows(2)
        .any(|pair| pair[0] == OsStr::new("--format") && pair[1] == OsStr::new("json"))
        || args.iter().any(|arg| arg == OsStr::new("--format=json"));
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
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
            if machine_mode {
                if write_failure(
                    &usage_failure(message, USAGE_ACTION),
                    OutputFormat::Json,
                    stdout,
                    stderr,
                    None,
                )
                .is_err()
                {
                    return output_failed(stderr);
                }
            } else {
                let _ = writeln!(stderr, "error: {message}\n  next: {USAGE_ACTION}");
            }
            return ExitCode::from(USAGE_EXIT);
        }
    };
    if let Command::Apply(args) = &cli.command {
        if args.backups.len() > activation::MAX_BACKUP_REFERENCES {
            let message = format!(
                "--backup may be given at most {} times",
                activation::MAX_BACKUP_REFERENCES
            );
            if machine_mode {
                if write_failure(
                    &usage_failure(message, "Correct the command arguments and retry."),
                    OutputFormat::Json,
                    stdout,
                    stderr,
                    None,
                )
                .is_err()
                {
                    return output_failed(stderr);
                }
            } else {
                let _ = writeln!(stderr, "error: {message}");
            }
            return ExitCode::from(USAGE_EXIT);
        }
    }
    let Cli { format, command } = cli;
    let name = command_path(&command);
    let (flag, production) = match &command {
        Command::Serve(args) => (Some(&args.posture), false),
        Command::Check(args) => (Some(&args.posture), args.production),
        Command::Test(args) => (Some(&args.posture), false),
        Command::Provision(args) => (Some(&args.posture), false),
        Command::Plan(args) | Command::Status(args) => (Some(&args.posture), false),
        Command::Apply(args) => (Some(&args.posture), false),
        Command::Records(args) => match &args.command {
            RecordsCommand::Apply(args) => (Some(&args.posture), false),
        },
        Command::Intents(args) => (Some(&args.posture), false),
        Command::Generate(args) => match &args.command {
            GenerateCommand::IdentityFacts(args) => (Some(&args.posture), false),
        },
        _ => (None, false),
    };
    let posture = if let Some(flag) = flag {
        let flag = flag.as_deref();
        let refusal = |code: &str, message: &str, action: &str| {
            report::failure(
                name,
                USAGE_EXIT,
                vec![json!({
                    "severity": "error", "code": code, "path": "/posture",
                    "message": message, "suggestedAction": action,
                })],
            )
        };
        let declaration = if production && flag == Some("development") {
            Err(refusal(
                "platform.posture.conflict",
                "--production and --posture development contradict each other",
                "Use one of them.",
            ))
        } else {
            registry_platform_config::declared_from(
                flag.or(production.then_some("production")),
                posture_environment,
            )
            .map_err(|error| refusal(error.code(), error.message(), error.suggested_action()))
        };
        match declaration {
            Ok(declared) => Some(declared),
            Err(report) => {
                return match write_failure(&report, format, stdout, stderr, None) {
                    Ok(()) => ExitCode::from(USAGE_EXIT),
                    Err(_) => output_failed(stderr),
                }
            }
        }
    } else {
        None
    };
    let declared = posture.unwrap_or(registry_scheduling::config::DEFAULT_POSTURE);
    let command = match command {
        Command::Api(args) => {
            return api_command(format_requested, stderr, || {
                registry_cli_api::run_api("scheduling", *args)
            });
        }
        Command::Connection { command } => {
            if let registry_cli_api::ConnectionCommand::Check(args) = &command {
                return match registry_cli_api::run_connection_check(
                    &args.file,
                    matches!(format, OutputFormat::Json),
                    args.deny_warnings,
                    registry_platform_buildinfo::DISPLAY_VERSION,
                ) {
                    Ok(code) => ExitCode::from(code),
                    Err(error) => {
                        let _ = writeln!(stderr, "error: {error}");
                        ExitCode::from(error.exit_code())
                    }
                };
            }
            return api_command(format_requested, stderr, || {
                registry_cli_api::run_connection("scheduling", command)
            });
        }
        Command::Serve(args) => {
            return serve(args, declared, format, format_requested, stdout, stderr);
        }
        Command::Provision(args) => return provision(&args, format, declared),
        Command::RstackDev(args) => return registry_rstack_dev::run(args, stdout, stderr),
        command => command,
    };
    let command_name = command_path(&command);
    match run(Cli { format, command }, declared) {
        Ok(mut report) => {
            // The exit code already tells the caller whether this refused;
            // the JSON must agree instead of reporting "ok": true underneath
            // a nonzero exit.
            let refusal = report_is_refusal(&report);
            if format == OutputFormat::Json {
                report = completed_report(report, command_name, refusal);
            } else if refusal {
                report["ok"] = json!(false);
            }
            let outcome = write_success(&report, format, stdout, stderr, posture);
            if outcome != ExitCode::SUCCESS {
                return outcome;
            }
            if refusal {
                ExitCode::from(DOMAIN_REFUSAL_EXIT)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            if let Some(configuration) = configuration_report(&error) {
                let exit = configuration_exit(&error);
                if write_configuration_report(
                    configuration,
                    format,
                    command_name,
                    exit,
                    stdout,
                    stderr,
                    posture,
                    configuration_explicit_settings(&error),
                )
                .is_err()
                {
                    return output_failed(stderr);
                }
                return ExitCode::from(exit);
            }
            let (exit, diagnostic) = classify_failure(&error);
            if write_failure(
                &report::failure(command_name, exit, vec![diagnostic]),
                format,
                stdout,
                stderr,
                posture,
            )
            .is_err()
            {
                return output_failed(stderr);
            }
            ExitCode::from(exit)
        }
    }
}

fn api_command(
    format_requested: bool,
    stderr: &mut dyn io::Write,
    execute: impl FnOnce() -> Result<(), registry_cli_api::ApiError>,
) -> ExitCode {
    if format_requested {
        let _ = writeln!(
            stderr,
            "error: --format does not apply to API connection commands; remove it and retry"
        );
        return ExitCode::from(USAGE_EXIT);
    }
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(stderr, "error: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}

/// The subcommand path a parsed invocation selected, as its report names it.
fn command_path(command: &Command) -> &'static str {
    match command {
        Command::RstackDev(_) => "rstack-dev",
        Command::Api(_) => "api",
        Command::Connection { .. } => "connection",
        Command::Serve(_) => "serve",
        Command::Init(_) => "init",
        Command::Check(_) => "check",
        Command::Test(_) => "test",
        Command::Explain(_) => "explain",
        Command::Package(_) => "package",
        Command::Plan(_) => "plan",
        Command::Provision(_) => "provision",
        Command::Apply(_) => "apply",
        Command::Status(_) => "status",
        Command::Records(RecordsArgs {
            command: RecordsCommand::Apply(_),
        }) => "records apply",
        Command::Intents(_) => "intents",
        Command::Generate(GenerateArgs {
            command: GenerateCommand::IdentityFacts(_),
        }) => "generate identity-facts",
    }
}

/// Runs the shared `provision` command, which writes its own report and sets
/// its own exit code. The global `--format` selects its report as it selects
/// every other command's.
fn provision(
    args: &registry_platform_provision::ProvisionArgs,
    format: OutputFormat,
    declared: registry_platform_config::DeclaredPosture,
) -> ExitCode {
    let shared = match format {
        OutputFormat::Human => registry_platform_provision::cli::OutputFormat::Human,
        OutputFormat::Json => registry_platform_provision::cli::OutputFormat::Json,
    };
    registry_platform_provision::run_provision(
        "schedulingctl",
        registry_platform_buildinfo::DISPLAY_VERSION,
        args,
        shared,
        declared,
        |path| provision::load(path, declared),
    )
}

fn run(cli: Cli, declared: DeclaredPosture) -> Result<Value> {
    match cli.command {
        Command::Api(_) | Command::Connection { .. } => {
            unreachable!("API commands handle their output before report dispatch")
        }
        Command::RstackDev(_) => unreachable!("development runner handles its own output"),
        Command::Serve(_) => unreachable!("serve replaces the ctl process before report dispatch"),
        Command::Provision(_) => {
            unreachable!("provision writes its own report before report dispatch")
        }
        Command::Init(args) => project::init(&args.project, &args.template),
        Command::Check(args) => {
            let checked = if args.runtime_config.is_some() {
                project::check(&args.project, false, declared)
            } else {
                project::check_with_acceptances(&args.project, args.deny_warnings, declared)
            };
            match &args.runtime_config {
                Some(runtime_config) => project::check_runtime_config(
                    &args.project,
                    runtime_config,
                    args.environment,
                    args.deny_warnings,
                    checked,
                    declared,
                ),
                None => checked,
            }
        }
        Command::Test(args) => project::test(&args.project, declared),
        Command::Explain(args) => project::explain(&args.project),
        Command::Package(args) => match args.output {
            Some(output) => project::package(&args.project, &output, args.revision.as_deref()),
            None => project::package_dry_run(&args.project, args.revision.as_deref()),
        },
        Command::Plan(args) => activation::plan(&args.runtime_config, declared),
        Command::Apply(args) => activation::apply(
            &args.runtime_config,
            args.operator_reference.as_deref(),
            &args.backups,
            declared,
        ),
        Command::Status(args) => activation::status(&args.runtime_config, declared),
        Command::Records(args) => match args.command {
            RecordsCommand::Apply(apply) => records::apply(&apply.config, &apply.records, declared),
        },
        Command::Intents(args) => intents::undelivered(&args.config, args.limit, declared),
        Command::Generate(args) => match args.command {
            GenerateCommand::IdentityFacts(args) => identity_facts::generate(
                &args.runtime_config,
                args.issuer.as_deref(),
                &args.output,
                declared,
            ),
        },
    }
}

const SCHEDULING: HelperSpec = HelperSpec {
    cli: "schedulingctl",
    binary: "scheduling",
    component: "scheduling",
    explicit_source: "--scheduling-bin or SCHEDULING_BIN",
    managed_env: "RSTACK_SCHEDULING_BIN",
};

fn serve(
    args: ServeArgs,
    declared: DeclaredPosture,
    format: OutputFormat,
    format_requested: bool,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> ExitCode {
    if format_requested {
        let message =
            "--format does not apply to serve because service output keeps the Scheduling runtime stream"
                .to_owned();
        if format == OutputFormat::Json {
            if write_failure(
                &usage_failure(message, "Remove --format and retry."),
                OutputFormat::Json,
                stdout,
                stderr,
                Some(declared),
            )
            .is_err()
            {
                return output_failed(stderr);
            }
        } else {
            let _ = writeln!(
                stderr,
                "error: {message}\n  next: Remove --format and retry."
            );
        }
        return ExitCode::from(USAGE_EXIT);
    }

    let binary = match resolve_managed(SCHEDULING, args.scheduling_bin.as_deref()) {
        Ok(Some(binary)) => binary,
        Ok(None) => args
            .scheduling_bin
            .unwrap_or_else(|| PathBuf::from("scheduling")),
        Err(error) => {
            let _ = writeln!(
                stderr,
                "schedulingctl serve could not select scheduling: {error:#}"
            );
            return ExitCode::from(OPERATIONAL_FAILURE_EXIT);
        }
    };
    let mut command = ProcessCommand::new(binary);
    command
        .arg("--runtime-config")
        .arg(args.runtime_config)
        .args(["--posture", declared.posture.as_str()])
        .arg("serve");
    replace_with_service(command, "scheduling", stderr)
}

#[cfg(unix)]
fn replace_with_service(
    mut command: ProcessCommand,
    name: &str,
    stderr: &mut dyn io::Write,
) -> ExitCode {
    use std::os::unix::process::CommandExt as _;

    let error = command.exec();
    let _ = writeln!(
        stderr,
        "schedulingctl serve could not start {name}: {error}"
    );
    ExitCode::from(OPERATIONAL_FAILURE_EXIT)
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
                .unwrap_or(OPERATIONAL_FAILURE_EXIT),
        ),
        Err(error) => {
            let _ = writeln!(
                stderr,
                "schedulingctl serve could not start {name}: {error}"
            );
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

/// A completed report may still describe a refusal: a fixture run with
/// failing cases, which always fails the build. An activation plan that
/// names a refusal apply would raise is a refusal too, except that the
/// candidate is already the active package: that plan reports
/// `changesPending: false` and nothing else. A check that refuses never
/// completes: its diagnostics are the refusal. The report is the evidence;
/// the exit code is the signal.
fn report_is_refusal(report: &Value) -> bool {
    if report["command"] == "plan" {
        return report["refusals"].as_array().is_some_and(|refusals| {
            refusals
                .iter()
                .any(|refusal| refusal["code"] != "schedulingctl.activation.package-already-active")
        });
    }
    report["fixtures"]
        .as_array()
        .is_some_and(|fixtures| fixtures.iter().any(|fixture| fixture["status"] == "failed"))
}

/// Complete a command's own report into the shared envelope: `ok` agrees
/// with the exit code, `status` names what happened, and a refusal points at
/// the member that says what to correct. A plan keeps its own `refusals`
/// list, and a fixture run's refusal joins the diagnostics its files
/// reported.
fn completed_report(mut report: Value, command: &str, refusal: bool) -> Value {
    report["ok"] = json!(!refusal);
    report["command"] = json!(command);
    let failed_fixtures = report["fixtures"]
        .as_array()
        .is_some_and(|fixtures| fixtures.iter().any(|fixture| fixture["status"] == "failed"));
    if report.get("status").is_none() {
        let status = match (command, refusal) {
            ("test", true) if failed_fixtures => "failed",
            (_, true) => "refused",
            ("test", false) => "passed",
            (_, false) => "complete",
        };
        report["status"] = json!(status);
    }
    if refusal {
        let (code, artifact, path, message, action) = if command == "plan" {
            (
                "schedulingctl.plan.refused",
                "database",
                "$.refusals",
                "The activation plan names a refusal apply would raise.",
                "Resolve each entry under refusals as its message names, then rerun schedulingctl plan --runtime-config FILE.",
            )
        } else {
            (
                "schedulingctl.test.fixtures-failed",
                "scheduling-project",
                "$.fixtures",
                "One or more offline synthetic fixture cases failed.",
                "Correct each failing case under fixtures, or the policy it exercises, then rerun schedulingctl test PROJECT.",
            )
        };
        let diagnostic = json!({
            "severity": "error",
            "code": code,
            "artifact": artifact,
            "path": path,
            "message": message,
            "suggestedAction": action,
        });
        if command == "plan" {
            let posture_mismatch = report["refusals"].as_array().and_then(|refusals| {
                refusals
                    .iter()
                    .find(|refusal| refusal["code"] == "platform.activation.posture-mismatch")
            });
            if let Some(refusal) = posture_mismatch {
                let mut diagnostic = refusal.clone();
                diagnostic["severity"] = json!("error");
                diagnostic["artifact"] = json!("database");
                match report["diagnostics"].as_array_mut() {
                    Some(diagnostics) => diagnostics.insert(0, diagnostic),
                    None => report["diagnostics"] = json!([diagnostic]),
                }
            }
        }
        match report["diagnostics"].as_array_mut() {
            Some(diagnostics) => diagnostics.push(diagnostic),
            None => report["diagnostics"] = json!([diagnostic]),
        }
    }
    report
}

/// The next step for a command line clap refused.
const USAGE_ACTION: &str =
    "Run schedulingctl --help, or the command with --help, and retry with the documented arguments.";

fn usage_failure(message: String, action: &str) -> Value {
    report::failure(
        "usage",
        USAGE_EXIT,
        vec![json!({
            "severity": "error",
            "code": "schedulingctl.usage-invalid",
            "artifact": "command-arguments",
            "path": "arguments",
            "message": message,
            "suggestedAction": action,
        })],
    )
}

/// The reader's report when a command refused a configuration file: the
/// project's own files, or a runtime file a command read.
pub(crate) fn configuration_report(error: &anyhow::Error) -> Option<&Report> {
    error.chain().find_map(|cause| {
        cause
            .downcast_ref::<project::RuntimeConfigRefusal>()
            .map(|refusal| &refusal.report)
            .or_else(|| cause.downcast_ref::<Report>())
    })
}

/// The explicit production settings the runtime file of a refused check
/// states, when it loaded.
fn configuration_explicit_settings(
    error: &anyhow::Error,
) -> Option<Vec<registry_cli_report::ExplicitSettingLine>> {
    error.chain().find_map(|cause| {
        cause
            .downcast_ref::<project::RuntimeConfigRefusal>()
            .and_then(|refusal| refusal.explicit_settings.clone())
    })
}

/// The exit code of a configuration refusal: an operational failure when the
/// runtime file could not be read at all, and otherwise a domain refusal.
fn configuration_exit(error: &anyhow::Error) -> u8 {
    let unavailable = error.chain().any(|cause| {
        cause
            .downcast_ref::<project::RuntimeConfigRefusal>()
            .is_some_and(|refusal| refusal.unavailable)
    });
    if unavailable {
        OPERATIONAL_FAILURE_EXIT
    } else {
        DOMAIN_REFUSAL_EXIT
    }
}

/// Print a configuration refusal unchanged: the CFG-DIAG-2 lines on stderr,
/// or, with `--format json`, the CFG-DIAG-1 diagnostics in the report
/// envelope on stdout.
#[allow(clippy::too_many_arguments)]
fn write_configuration_report(
    report: &Report,
    format: OutputFormat,
    command: &str,
    exit: u8,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
    posture: Option<DeclaredPosture>,
    explicit_settings: Option<Vec<registry_cli_report::ExplicitSettingLine>>,
) -> io::Result<()> {
    if format == OutputFormat::Json {
        let mut envelope = json!({
            "ok": false,
            "command": command,
            "status": report::failure_status(exit),
            "diagnostics": report.to_json_value(),
        });
        if let Some(files) = report.files_checked() {
            envelope["filesChecked"] = json!(files);
        }
        report::write_with_settings(&envelope, stdout, posture, explicit_settings)
    } else {
        write_check_verdict(command, stderr);
        let _ = write!(stderr, "{}", report.render_human());
        for setting in explicit_settings.iter().flatten() {
            write_explicit_setting(
                setting.code.as_str(),
                setting.pointer.as_deref().unwrap_or_default(),
                setting.summary.as_str(),
                stderr,
            )?;
        }
        Ok(())
    }
}

/// The line that states one explicit production setting.
fn write_explicit_setting(
    code: &str,
    pointer: &str,
    summary: &str,
    out: &mut dyn io::Write,
) -> io::Result<()> {
    writeln!(
        out,
        "{}",
        registry_platform_config::explicit_setting_notice(code, pointer, summary)
    )
}

/// The line that opens a refused check, as the other check commands print it.
fn write_check_verdict(command: &str, stderr: &mut dyn io::Write) {
    if command == "check" {
        let _ = writeln!(stderr, "schedulingctl check refused the input.");
    }
}

fn classify_failure(error: &anyhow::Error) -> (u8, Value) {
    if let Some(facts) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<identity_facts::FactsError>())
    {
        let exit = if facts.is_operational() {
            OPERATIONAL_FAILURE_EXIT
        } else {
            DOMAIN_REFUSAL_EXIT
        };
        return (
            exit,
            json!({
                "severity": "error",
                "code": facts.code(),
                "artifact": facts.artifact(),
                "path": facts.path(),
                "message": facts.to_string(),
                "suggestedAction": facts.suggested_action(),
            }),
        );
    }
    let io_failure = error.chain().any(|cause| cause.is::<std::io::Error>());
    // An apply that committed and then lost its response audit entry is not
    // a refusal: the activation stands, and the operator restores the audit
    // destination and confirms the ledger.
    if let Some(applied) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<activation::AppliedUnaudited>())
    {
        return (
            OPERATIONAL_FAILURE_EXIT,
            json!({
                "severity": "error",
                "code": "schedulingctl.activation.applied-unaudited",
                "artifact": "audit",
                "path": "audit.path",
                "message": applied.to_string(),
                "suggestedAction": "Restore the schedulingctl audit destination, then run `schedulingctl status --runtime-config FILE` to confirm the active package.",
            }),
        );
    }
    // A runtime configuration that will not load is a defect in an authored
    // document; a store that cannot be reached is a defect in the deployment
    // environment. Both name their own artifact instead of hiding behind the
    // generic authoring refusal.
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<RuntimeConfigError>().is_some())
    {
        return (
            DOMAIN_REFUSAL_EXIT,
            json!({
                "severity": "error",
                "code": "schedulingctl.runtime-configuration.invalid",
                "artifact": "runtime-configuration",
                "path": "runtime.yaml",
                "message": format!("{error:#}"),
                "suggestedAction": "Correct the runtime configuration the message names, then retry.",
            }),
        );
    }
    if error.chain().any(|cause| {
        cause.is::<AuditUnavailable>()
            || matches!(
                cause.downcast_ref::<RuntimeError>(),
                Some(RuntimeError::AuditDestination(_))
            )
    }) {
        return (
            OPERATIONAL_FAILURE_EXIT,
            json!({
                "severity": "error",
                "code": "schedulingctl.audit-unavailable",
                "artifact": "audit",
                "path": "audit.path",
                "message": format!("{error:#}"),
                "suggestedAction": "Restore the schedulingctl audit destination beside audit.path, then retry.",
            }),
        );
    }
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<HookActivationError>().is_some())
    {
        return (
            DOMAIN_REFUSAL_EXIT,
            json!({
                "severity": "error",
                "code": activation::HOOK_DESTINATIONS_CODE,
                "artifact": "runtime-configuration",
                "path": "destinations.hooks",
                "message": format!("{error:#}"),
                "suggestedAction": activation::HOOK_DESTINATIONS_ACTION,
            }),
        );
    }
    if let Some(StoreError::DatabaseTransport(error)) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<StoreError>())
    {
        return (
            DOMAIN_REFUSAL_EXIT,
            json!({
                "severity": "error",
                "code": error.code(),
                "artifact": "database",
                "path": error.database_pointer(),
                "message": error.to_string(),
                "suggestedAction": error.suggested_action(),
            }),
        );
    }
    if let Some(activation::Refusal(refusal)) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<activation::Refusal>())
    {
        let (path, suggested_action) = match refusal {
            StoreError::PostureMismatch { action, .. } => ("/database", *action),
            _ => (
                "database",
                "Run the command the message names, or correct what it names, then retry.",
            ),
        };
        return (
            DOMAIN_REFUSAL_EXIT,
            json!({
                "severity": "error",
                "code": activation::refusal_code(refusal),
                "artifact": "database",
                "path": path,
                "message": format!("{error:#}"),
                "suggestedAction": suggested_action,
            }),
        );
    }
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<StoreError>().is_some())
    {
        return (
            OPERATIONAL_FAILURE_EXIT,
            json!({
                "severity": "error",
                "code": "schedulingctl.store-unavailable",
                "artifact": "database",
                "path": "database",
                "message": format!("{error:#}"),
                "suggestedAction": "Restore the Scheduling database or its credentials, then retry.",
            }),
        );
    }
    if io_failure {
        (
            OPERATIONAL_FAILURE_EXIT,
            json!({
                "severity": "error",
                "code": "schedulingctl.io-failure",
                "artifact": "filesystem",
                "path": "filesystem",
                "message": format!("{error:#}"),
                "suggestedAction": "Correct the path or permissions, then retry.",
            }),
        )
    } else {
        (
            DOMAIN_REFUSAL_EXIT,
            json!({
                "severity": "error",
                "code": "schedulingctl.refused",
                "artifact": "scheduling-project",
                "path": AUTHORED_POLICY_FILE,
                "message": format!("{error:#}"),
                "suggestedAction": "Correct the authored input the message names, then retry.",
            }),
        )
    }
}

fn write_success(
    report: &Value,
    format: OutputFormat,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
    posture: Option<DeclaredPosture>,
) -> ExitCode {
    let result = match format {
        OutputFormat::Json => report::write_with_posture(report, stdout, posture),
        OutputFormat::Human => render_human(report, stdout),
    };
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        output_failed(stderr)
    }
}

/// The exit for a report that could not be written to standard output.
fn output_failed(stderr: &mut dyn io::Write) -> ExitCode {
    let _ = writeln!(stderr, "schedulingctl: output could not be written");
    ExitCode::from(OPERATIONAL_FAILURE_EXIT)
}

fn write_failure(
    report: &Value,
    format: OutputFormat,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
    posture: Option<DeclaredPosture>,
) -> io::Result<()> {
    if format == OutputFormat::Json {
        return report::write_with_posture(report, stdout, posture);
    }
    write_check_verdict(report["command"].as_str().unwrap_or(""), stderr);
    if let Some(diagnostics) = report["diagnostics"].as_array() {
        for finding in diagnostics {
            let _ = writeln!(
                stderr,
                "{}[{}] {}: {}",
                finding["severity"].as_str().unwrap_or("error"),
                finding["code"].as_str().unwrap_or("schedulingctl.refused"),
                finding["path"].as_str().unwrap_or("command"),
                finding["message"].as_str().unwrap_or("command refused"),
            );
            if let Some(action) = finding["suggestedAction"].as_str() {
                let _ = writeln!(stderr, "  next: {action}");
            }
        }
    }
    if report["command"] == "check" {
        if let Ok(diagnostics) =
            serde_json::from_value::<Vec<Diagnostic>>(report["diagnostics"].clone())
        {
            let _ = writeln!(stderr, "{}", Report::new(diagnostics).summary());
        }
    }
    Ok(())
}

fn human_lead(report: &Value) -> String {
    let command = report["command"].as_str().unwrap_or("command");
    let failed_fixtures = report["fixtures"]
        .as_array()
        .is_some_and(|fixtures| fixtures.iter().any(|fixture| fixture["status"] == "failed"));
    match command {
        "check" => "Authoring check passed.".to_owned(),
        "test" if failed_fixtures => "Offline synthetic fixtures reported failures.".to_owned(),
        "test" => "Offline synthetic fixtures passed.".to_owned(),
        "package" if report["dryRun"] == true => "Package planned; nothing was written.".to_owned(),
        "package" => "Package written.".to_owned(),
        "plan" if report["changesPending"] == false => {
            "Activation planned: the package is already active; nothing needs applying.".to_owned()
        }
        "plan" => "Activation planned; nothing was written.".to_owned(),
        "apply" if report["change"] == "none" => {
            "The package is already active; nothing was changed.".to_owned()
        }
        "apply" => "Package activated.".to_owned(),
        "status" => "Activation status read.".to_owned(),
        "records apply" => "Environment records applied.".to_owned(),
        "intents" => "Undelivered delivery intents listed.".to_owned(),
        "generate identity-facts" => "Identity facts written.".to_owned(),
        _ => format!("{command} succeeded."),
    }
}

fn render_human(report: &Value, stdout: &mut dyn io::Write) -> io::Result<()> {
    writeln!(stdout, "{}", human_lead(report))?;
    if let Some(fields) = report.as_object() {
        for (key, value) in fields {
            if matches!(
                key.as_str(),
                "ok" | "command" | "diagnostics" | "filesChecked" | "explicitProductionSettings"
            ) || value.is_null()
            {
                continue;
            }
            if key == "fixtures" {
                write_fixture_results(value, stdout)?;
                continue;
            }
            let rendered = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string());
            writeln!(stdout, "{key}: {rendered}")?;
        }
    }
    if let Some(checked) = checked_diagnostics(report)? {
        write!(stdout, "{}", checked.render_human())?;
    }
    for setting in report["explicitProductionSettings"]
        .as_array()
        .into_iter()
        .flatten()
    {
        write_explicit_setting(
            setting["code"].as_str().unwrap_or_default(),
            setting["pointer"].as_str().unwrap_or_default(),
            setting["summary"].as_str().unwrap_or_default(),
            stdout,
        )?;
    }
    Ok(())
}

/// One line for each failing fixture case, then the count of each result.
fn write_fixture_results(fixtures: &Value, stdout: &mut dyn io::Write) -> io::Result<()> {
    let (mut passed, mut failed) = (0, 0);
    for fixture in fixtures.as_array().into_iter().flatten() {
        let file = fixture["file"].as_str().unwrap_or_default();
        if let Some(refusal) = fixture["calendarRefusal"].as_str() {
            failed += 1;
            writeln!(stdout, "failed: {file}: {refusal}")?;
        }
        for case in fixture["cases"].as_array().into_iter().flatten() {
            if case["status"] == "pass" {
                passed += 1;
                continue;
            }
            failed += 1;
            writeln!(
                stdout,
                "failed: {file}: {}: {}",
                case["name"].as_str().unwrap_or_default(),
                case["detail"].as_str().unwrap_or_default()
            )?;
        }
    }
    writeln!(stdout, "fixture cases: {passed} passed, {failed} failed")
}

/// The diagnostics a command that read the project's files reports beside
/// its outcome, as the shared report that renders them with its summary line
/// (CFG-DIAG-2). A refusal's diagnostics are written by
/// [`write_configuration_report`].
fn checked_diagnostics(report: &Value) -> io::Result<Option<Report>> {
    let Some(diagnostics) = report
        .get("diagnostics")
        .filter(|_| report.get("filesChecked").is_some() || report["command"] == "status")
    else {
        return Ok(None);
    };
    let diagnostics =
        serde_json::from_value::<Vec<Diagnostic>>(diagnostics.clone()).map_err(io::Error::other)?;
    let mut checked = Report::new(diagnostics);
    if let Some(files) = report["filesChecked"].as_u64() {
        checked.set_files_checked(usize::try_from(files).map_err(io::Error::other)?);
    }
    Ok(Some(checked))
}

/// Command tree available to command-reference tooling.
#[must_use]
pub fn command() -> clap::Command {
    Cli::command()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use registry_platform_audit::operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS;
    use registry_platform_audit::InvalidOperatorReference;
    use registry_scheduling_core::{SCHEDULING_CTL_REPORT_API_VERSION, SCHEDULING_CTL_REPORT_KIND};

    use super::*;

    /// Run one invocation in JSON mode and return its exit code, its report
    /// (null when stdout carried no report), and its stderr.
    fn run_json(arguments: &[&str]) -> (ExitCode, Value, Vec<u8>) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut all = vec![
            OsString::from("schedulingctl"),
            OsString::from("--format=json"),
        ];
        all.extend(arguments.iter().map(OsString::from));
        let exit = main_entry_from(all, &mut stdout, &mut stderr);
        let report = serde_json::from_slice(&stdout).unwrap_or(Value::Null);
        assert_envelope(&stdout, &report, exit);
        (exit, report, stderr)
    }

    /// Every JSON report opens with `ok`, `command`, and `status` in that
    /// order, then names its format; `ok` is true exactly when the process
    /// exits zero, and a report that is not ok carries at least one
    /// diagnostic naming the next step.
    fn assert_envelope(stdout: &[u8], report: &Value, exit: ExitCode) {
        let text = String::from_utf8_lossy(stdout);
        let head = text
            .lines()
            .filter_map(|line| line.strip_prefix("  \""))
            .filter_map(|line| line.split_once('"').map(|(key, _)| key))
            .take(5)
            .collect::<Vec<_>>();
        assert_eq!(
            head,
            ["ok", "command", "status", "apiVersion", "kind"],
            "{text}"
        );
        assert_eq!(report["apiVersion"], SCHEDULING_CTL_REPORT_API_VERSION);
        assert_eq!(report["kind"], SCHEDULING_CTL_REPORT_KIND);
        assert!(report["command"].as_str().is_some_and(|c| !c.is_empty()));
        assert!(report["status"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(report["ok"], json!(exit == ExitCode::SUCCESS), "{text}");
        if exit != ExitCode::SUCCESS {
            let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
            assert!(!diagnostics.is_empty(), "{text}");
            for diagnostic in diagnostics {
                assert!(
                    diagnostic["suggestedAction"]
                        .as_str()
                        .is_some_and(|action| !action.is_empty()),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn runtime_inputs_require_the_named_flag() {
        for args in [
            vec![
                "schedulingctl",
                "records",
                "apply",
                "--runtime-config",
                "/runtime.yaml",
                "/records.yaml",
            ],
            vec![
                "schedulingctl",
                "intents",
                "--runtime-config",
                "/runtime.yaml",
            ],
        ] {
            assert!(Cli::try_parse_from(args).is_ok());
        }
        for args in [
            vec![
                "schedulingctl",
                "records",
                "apply",
                "/runtime.yaml",
                "/records.yaml",
            ],
            vec!["schedulingctl", "intents", "/runtime.yaml"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn a_successful_report_names_its_status() {
        let (_root, project) = initialized("standalone-exact-time");
        let project = project.to_str().unwrap();
        let (_, report, _) = run_json(&["check", project]);
        assert_eq!(report["status"], "complete");
        let (_, report, _) = run_json(&["test", project]);
        assert_eq!(report["status"], "complete");
        assert_eq!(report["outcome"], "passed");
        let (_, report, _) = run_json(&["explain", project]);
        assert_eq!(report["status"], "complete");
        let (_, report, _) = run_json(&["package", project, "--dry-run"]);
        assert_eq!(report["status"], "complete");
    }

    /// The committed report example is what `schedulingctl check
    /// products/scheduling/examples/standalone-exact-time --format json`
    /// writes from the repository root, byte for byte.
    #[test]
    fn the_committed_report_example_is_check_output() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let relative = "products/scheduling/examples/standalone-exact-time";
        let temporary =
            tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        let source = root.join(relative);
        let project = temporary.path();
        std::fs::create_dir(project.join("fixtures")).unwrap();
        for file in [
            "dev-journeys.yaml",
            "dev.yaml",
            "fixtures/counter-stations.yaml",
            "fixtures/fold-day-rebooking.yaml",
            "records.yaml",
            "runtime.example.yaml",
            "scheduling.yaml",
        ] {
            std::fs::write(
                project.join(file),
                std::fs::read(source.join(file)).unwrap(),
            )
            .unwrap();
        }
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_with_posture_environment(
            [
                "schedulingctl",
                "check",
                project.to_str().unwrap(),
                "--format=json",
                "--posture=production",
            ],
            &mut stdout,
            &mut stderr,
            None,
        );
        assert_eq!(
            exit,
            ExitCode::SUCCESS,
            "{}",
            String::from_utf8_lossy(&stdout)
        );
        let mut report: Value = serde_json::from_slice(&stdout).unwrap();
        assert_envelope(&stdout, &report, exit);
        report["project"] = json!(relative);
        let mut written = Vec::new();
        report::write_with_posture(
            &report,
            &mut written,
            Some(registry_scheduling::config::DEFAULT_POSTURE),
        )
        .unwrap();
        let committed = std::fs::read_to_string(
            root.join("products/scheduling/examples/formats/ctl-report.json"),
        )
        .unwrap();
        let sample: Value = serde_json::from_str(&committed).unwrap();
        let sample_version = sample["version"]
            .as_str()
            .filter(|version| !version.is_empty())
            .expect("the report example carries a displayed binary version");
        let written = String::from_utf8(written).unwrap();
        let actual_version = format!(
            "  \"version\": {},\n",
            serde_json::to_string(registry_platform_buildinfo::DISPLAY_VERSION).unwrap()
        );
        assert_eq!(written.matches(&actual_version).count(), 1, "{written}");
        let sample_version = format!(
            "  \"version\": {},\n",
            serde_json::to_string(sample_version).unwrap()
        );
        let normalized = written.replacen(&actual_version, &sample_version, 1);
        assert!(
            normalized == committed,
            "products/scheduling/examples/formats/ctl-report.json drifted; rerun \
             `schedulingctl check {relative} --format json` from the repository root \
             and commit its output"
        );
    }

    #[test]
    fn a_failure_without_its_own_report_is_named_by_its_exit_class() {
        let (exit, report, _) = run_json(&["check"]);
        assert_eq!(exit, ExitCode::from(USAGE_EXIT));
        assert_eq!(report["command"], "usage");
        assert_eq!(report["status"], "usage-error");

        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("missing");
        let (exit, report, _) = run_json(&["check", missing.to_str().unwrap()]);
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
        assert_eq!(report["command"], "check");
        assert_eq!(report["status"], "operational-failure");

        let (exit, report, _) = run_json(&["explain", missing.to_str().unwrap()]);
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
        assert_eq!(report["command"], "explain");

        let (_root, project) = initialized("standalone-exact-time");
        let (exit, report, _) = run_json(&[
            "package",
            project.to_str().unwrap(),
            "--output",
            project.to_str().unwrap(),
        ]);
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert_eq!(report["command"], "package");
        assert_eq!(report["status"], "domain-refusal");
    }

    #[test]
    fn a_plan_posture_mismatch_has_the_shared_top_diagnostic() {
        let report = completed_report(
            json!({"refusals": [{
                "code": "platform.activation.posture-mismatch",
                "path": "/database",
                "message": "Activation posture differs.",
                "suggestedAction": "Use the matching deployment posture."
            }]}),
            "plan",
            true,
        );
        assert_eq!(
            report["diagnostics"][0]["code"],
            "platform.activation.posture-mismatch"
        );
        assert_eq!(report["diagnostics"][0]["path"], "/database");
        assert_eq!(
            report["diagnostics"][0]["suggestedAction"],
            "Use the matching deployment posture."
        );
    }

    /// A plan that names a refusal keeps its own `refusals` member and
    /// points at it, so a caller reading only the envelope finds the next
    /// step; a plan that refuses nothing is complete.
    #[test]
    fn a_refused_plan_points_at_its_refusals() {
        let plan = json!({
            "ok": true,
            "command": "plan",
            "refusals": [{"code": "schedulingctl.activation.database-id-mismatch", "message": "m"}],
        });
        let report = completed_report(plan, "plan", true);
        assert_eq!(report["ok"], false);
        assert_eq!(report["status"], "refused");
        assert_eq!(report["refusals"][0]["message"], "m");
        assert_eq!(
            report["diagnostics"][0]["code"],
            "schedulingctl.plan.refused"
        );
        assert_eq!(report["diagnostics"][0]["path"], "$.refusals");

        let report = completed_report(
            json!({"ok": true, "command": "plan", "refusals": []}),
            "plan",
            false,
        );
        assert_eq!(report["ok"], true);
        assert_eq!(report["status"], "complete");
        assert!(report.get("diagnostics").is_none());
    }

    fn apply_args<'a>(flag: &'a str, value: &'a str) -> [&'a str; 5] {
        ["apply", "--runtime-config", "runtime.yaml", flag, value]
    }

    fn assert_usage_refusal(
        case: &str,
        arguments: &[&str],
        flag: &str,
        reason: Option<&str>,
        leak: Option<&str>,
    ) {
        for format in ["human", "json"] {
            let mut all = vec![OsString::from("schedulingctl"), OsString::from("--format")];
            all.push(OsString::from(format));
            all.extend(arguments.iter().copied().map(OsString::from));
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let exit = main_entry_from(all, &mut stdout, &mut stderr);
            let output = format!(
                "{}{}",
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr)
            );
            assert_eq!(exit, ExitCode::from(USAGE_EXIT), "{case} ({format})");
            assert!(output.contains(flag), "missing {flag}: {case} ({format})");
            assert!(
                output.contains("--help"),
                "missing --help: {case} ({format})"
            );
            if let Some(reason) = reason {
                assert!(output.contains(reason), "missing reason: {case} ({format})");
            }
            if let Some(leak) = leak {
                assert!(!output.contains(leak), "leaked value: {case} ({format})");
            }
            if format == "json" {
                assert!(stderr.is_empty(), "json stderr: {case}");
                let Ok(report) = serde_json::from_slice::<Value>(&stdout) else {
                    panic!("invalid json: {case}");
                };
                assert_eq!(report["ok"], json!(false), "{case}");
                assert_eq!(report["command"], "usage", "{case}");
                assert_eq!(report["status"], "usage-error", "{case}");
            } else {
                assert!(stdout.is_empty(), "human stdout: {case}");
            }
        }
    }

    #[test]
    fn a_usage_error_never_repeats_a_rejected_argument_value() {
        let sentinel = "sentinel-7f3a9c";
        let control = format!("{sentinel}\n");
        let spaced = format!("change {sentinel}");
        let leading_hyphen = format!("--operator-reference=-{sentinel}");
        let whitespace = format!(" {sentinel} ");
        let non_ascii = format!("{sentinel}-é");
        let too_long = format!(
            "A{sentinel}{}",
            "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS - sentinel.len())
        );
        assert_eq!(too_long.len(), MAXIMUM_OPERATOR_REFERENCE_CHARS + 1);
        let unknown = format!("--operator-reference={sentinel}");
        for (case, value) in [
            ("control", control.as_str()),
            ("space", spaced.as_str()),
            ("whitespace", whitespace.as_str()),
            ("non-ascii", non_ascii.as_str()),
            ("65-char", too_long.as_str()),
        ] {
            let args = apply_args("--operator-reference", value);
            assert_usage_refusal(case, &args, "--operator-reference", None, Some(sentinel));
        }
        assert_usage_refusal(
            "lead-hyphen",
            &["apply", "--runtime-config", "runtime.yaml", &leading_hyphen],
            "--operator-reference",
            None,
            Some(sentinel),
        );
        // The option records its value only as a hash, so an unknown token on
        // the same command line is not named.
        assert_usage_refusal(
            "unknown-flag",
            &["check", "project", &unknown],
            "unexpected argument",
            None,
            Some(sentinel),
        );
    }

    #[test]
    fn a_validator_reason_survives_as_the_usage_message() {
        for (case, value, reason) in [
            (
                "blank-backup",
                "",
                "--backup must be between 1 and 256 bytes",
            ),
            (
                "control-backup",
                "line\nbreak",
                "--backup must not contain control characters",
            ),
        ] {
            let args = apply_args("--backup", value);
            assert_usage_refusal(
                case,
                &args,
                "--backup",
                Some(reason),
                (!value.is_empty()).then_some(value),
            );
        }
        let guidance = InvalidOperatorReference.to_string();
        let too_long = format!("A{}", "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS));
        for (case, value) in [
            ("control-op", "change\n42"),
            ("space-op", "change 42"),
            ("blank-op", ""),
            ("lead-punct-op", ".CHG-42"),
            ("lead-space-op", " CHG-42"),
            ("trail-space-op", "CHG-42 "),
            ("non-ascii-op", "CHG-é"),
            ("65-char-op", too_long.as_str()),
        ] {
            let args = apply_args("--operator-reference", value);
            assert_usage_refusal(
                case,
                &args,
                "--operator-reference",
                Some(&guidance),
                (!value.is_empty()).then_some(value),
            );
        }
    }

    #[test]
    fn activation_operator_text_outside_its_bounds_is_a_usage_error() {
        let guidance = InvalidOperatorReference.to_string();
        let max_operator = format!(
            "A.b_c:d/e#f-{}",
            "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS - 12)
        );
        let max_backup = "x".repeat(activation::MAX_OPERATOR_TEXT_BYTES);
        for (case, value) in [("1-char", "a"), ("64-char", max_operator.as_str())] {
            let Ok(parsed) = Cli::try_parse_from([
                "schedulingctl",
                "apply",
                "--runtime-config",
                "runtime.yaml",
                "--operator-reference",
                value,
                "--backup",
                "change 42",
                "--backup",
                &max_backup,
            ]) else {
                panic!("expected valid apply parse: {case}");
            };
            match parsed.command {
                Command::Apply(args) => {
                    assert!(args.operator_reference.as_deref() == Some(value), "{case}");
                    assert!(args.backups == ["change 42", max_backup.as_str()], "{case}");
                }
                _ => panic!("expected apply command: {case}"),
            }
        }

        let long_operator = format!("A{}", "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS));
        for (case, value) in [
            ("control", "change\n42"),
            ("65-char", long_operator.as_str()),
        ] {
            let (exit, report, _) = run_json(&apply_args("--operator-reference", value));
            assert_eq!(exit, ExitCode::from(2), "{case}");
            assert_eq!(report["command"], "usage", "{case}");
            let msg = report["diagnostics"][0]["message"]
                .as_str()
                .expect("message");
            assert!(
                msg.contains("--operator-reference")
                    && msg.contains(&guidance)
                    && !msg.contains(value),
                "{case}"
            );
            assert!(
                report["diagnostics"][0]["suggestedAction"]
                    .as_str()
                    .is_some_and(|action| action.contains("--help")),
                "{case}"
            );
        }

        let long = "x".repeat(activation::MAX_OPERATOR_TEXT_BYTES + 1);
        let (exit, report, _) = run_json(&apply_args("--backup", &long));
        assert_eq!(exit, ExitCode::from(2));
        assert_eq!(report["command"], "usage");
        assert!(report["diagnostics"][0]["message"]
            .as_str()
            .expect("backup message")
            .contains("--backup must be between 1 and 256 bytes"));

        let mut arguments = vec!["apply", "--runtime-config", "runtime.yaml"];
        for _ in 0..=activation::MAX_BACKUP_REFERENCES {
            arguments.extend(["--backup", "snapshot"]);
        }
        let (exit, report, _) = run_json(&arguments);
        assert_eq!(exit, ExitCode::from(2));
        assert!(report["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("--backup may be given at most 16 times"));
    }

    #[test]
    fn a_plan_naming_a_refusal_is_a_refusal_unless_the_package_is_already_active() {
        let plan = |codes: &[&str]| {
            json!({
                "command": "plan",
                "refusals": codes
                    .iter()
                    .map(|code| json!({"code": code, "message": "m"}))
                    .collect::<Vec<_>>(),
            })
        };
        assert!(!report_is_refusal(&plan(&[])));
        assert!(!report_is_refusal(&plan(&[
            "schedulingctl.activation.package-already-active"
        ])));
        assert!(report_is_refusal(&plan(&[
            "schedulingctl.activation.database-id-mismatch"
        ])));
        assert!(report_is_refusal(&plan(&[
            "schedulingctl.activation.package-already-active",
            "schedulingctl.activation.database-id-mismatch"
        ])));
    }

    #[test]
    fn an_activation_refusal_is_a_domain_refusal_and_a_store_failure_is_operational() {
        let refusal = activation::refusal_or_failure(StoreError::NotActivated)
            .context("reading the Scheduling activation ledger");
        let (exit, diagnostic) = classify_failure(&refusal);
        assert_eq!(exit, DOMAIN_REFUSAL_EXIT);
        assert_eq!(diagnostic["code"], "schedulingctl.activation.not-activated");
        assert!(diagnostic["message"]
            .as_str()
            .unwrap()
            .contains("run `schedulingctl plan --runtime-config FILE` then `schedulingctl apply --runtime-config FILE`"));

        let (exit, diagnostic) =
            classify_failure(&activation::refusal_or_failure(StoreError::Corrupt));
        assert_eq!(exit, OPERATIONAL_FAILURE_EXIT);
        assert_eq!(diagnostic["code"], "schedulingctl.store-unavailable");
    }

    #[test]
    fn a_hook_destination_apply_cannot_run_is_the_refusal_plan_reports() {
        let refused = anyhow::Error::new(HookActivationError::SigningMaterial(
            "destinations.hooks.appointment-events.hmacSha256KeyRef has 65 bytes".to_owned(),
        ))
        .context("activating the candidate policy's hook destinations");
        let (exit, diagnostic) = classify_failure(&refused);
        assert_eq!(exit, DOMAIN_REFUSAL_EXIT);
        assert_eq!(diagnostic["code"], activation::HOOK_DESTINATIONS_CODE);
        assert_eq!(diagnostic["artifact"], "runtime-configuration");
        assert_eq!(diagnostic["path"], "destinations.hooks");
        assert!(diagnostic["message"]
            .as_str()
            .unwrap()
            .contains("destinations.hooks.appointment-events.hmacSha256KeyRef has 65 bytes"));
        assert_eq!(
            diagnostic["suggestedAction"],
            activation::HOOK_DESTINATIONS_ACTION
        );
    }

    #[test]
    fn an_unavailable_audit_is_an_operational_failure_and_an_unaudited_apply_says_it_applied() {
        let destination = anyhow::Error::new(
            registry_scheduling::runtime::RuntimeError::AuditDestination("closed".to_owned()),
        )
        .context("opening the schedulingctl audit destination");
        let (exit, diagnostic) = classify_failure(&destination);
        assert_eq!(exit, OPERATIONAL_FAILURE_EXIT);
        assert_eq!(diagnostic["code"], "schedulingctl.audit-unavailable");

        struct Refusing;
        impl io::Write for Refusing {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("refused"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let audit = registry_scheduling::audit::SchedulingAudit::new(
            registry_platform_audit::AuditWriter::from_line_sink(
                Box::new(Refusing),
                registry_platform_config::Posture::Production,
            ),
        );
        // A stream append waits on the Tokio timer.
        let unavailable = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(audit.activation_request(uuid::Uuid::new_v4(), json!({})))
            .expect_err("the refusing sink refuses the append");
        let request = anyhow::Error::new(unavailable)
            .context("writing the activation.apply request audit entry; nothing was applied");
        let (exit, diagnostic) = classify_failure(&request);
        assert_eq!(exit, OPERATIONAL_FAILURE_EXIT);
        assert_eq!(diagnostic["code"], "schedulingctl.audit-unavailable");

        let applied = anyhow::Error::new(activation::AppliedUnaudited {
            recorded: true,
            package_digest: "sha256:00".to_owned(),
            activation_id: uuid::Uuid::nil(),
            cause: "audit destination is unavailable".to_owned(),
        });
        let (exit, diagnostic) = classify_failure(&applied);
        assert_eq!(exit, OPERATIONAL_FAILURE_EXIT);
        assert_eq!(
            diagnostic["code"],
            "schedulingctl.activation.applied-unaudited"
        );
        assert!(diagnostic["message"]
            .as_str()
            .unwrap()
            .contains("`schedulingctl status --runtime-config FILE`"));
    }

    /// A failure report that cannot be written is an operational failure that
    /// says so on standard error, not a refusal whose report silently vanished.
    #[test]
    fn a_failure_report_that_cannot_be_written_is_an_operational_failure() {
        struct ClosedStdout;
        impl io::Write for ClosedStdout {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for arguments in [
            vec!["schedulingctl", "--format=json", "no-such-command"],
            vec![
                "schedulingctl",
                "--format=json",
                "check",
                "/nonexistent/schedulingctl-project",
            ],
            vec![
                "schedulingctl",
                "--format=json",
                "check",
                "--runtime-config",
                "/nonexistent/runtime.yaml",
            ],
        ] {
            let mut stderr = Vec::new();
            let exit = main_entry_from(arguments.clone(), &mut ClosedStdout, &mut stderr);
            assert_eq!(
                exit,
                ExitCode::from(OPERATIONAL_FAILURE_EXIT),
                "{arguments:?}"
            );
            assert!(
                String::from_utf8_lossy(&stderr).contains("output could not be written"),
                "{arguments:?}: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
    }

    fn initialized(template: &str) -> (tempfile::TempDir, PathBuf) {
        // Canonical, because the runtime configuration loader refuses a path
        // reached through a symbolic link and the system temporary
        // directory is one on some platforms.
        let root =
            tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        let project = root.path().join("project");
        project::init(&project, template).unwrap();
        (root, project)
    }

    #[test]
    fn canonical_command_shapes_and_default_format_are_stable() {
        let cli = Cli::try_parse_from(["schedulingctl", "check", "/tmp/project"]).unwrap();
        assert_eq!(cli.format, OutputFormat::Human);
        let Command::Check(args) = cli.command else {
            panic!("expected check")
        };
        assert_eq!(args.project, PathBuf::from("/tmp/project"));
        assert!(!args.deny_warnings);
        assert!(args.runtime_config.is_none() && !args.environment);

        // `--format` matches every sibling ctl's value names: `human` and
        // `json`, never `text`.
        let cli = Cli::try_parse_from([
            "schedulingctl",
            "--format",
            "human",
            "check",
            "/tmp/project",
        ])
        .unwrap();
        assert_eq!(cli.format, OutputFormat::Human);
        assert!(Cli::try_parse_from([
            "schedulingctl",
            "--format",
            "text",
            "check",
            "/tmp/project"
        ])
        .is_err());

        let cli = Cli::try_parse_from([
            "schedulingctl",
            "check",
            "/tmp/project",
            "--deny-warnings",
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--environment",
        ])
        .unwrap();
        let Command::Check(args) = cli.command else {
            panic!("expected check")
        };
        assert!(args.deny_warnings && args.environment);
        assert_eq!(
            args.runtime_config,
            Some(PathBuf::from("/tmp/runtime.yaml"))
        );
        // Substitution applies only to a runtime file the check reads.
        assert!(
            Cli::try_parse_from(["schedulingctl", "check", "/tmp/project", "--environment"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["schedulingctl", "check", "/tmp/project", "--deny-findings"])
                .is_err()
        );

        let cli =
            Cli::try_parse_from(["schedulingctl", "--format", "json", "test", "/tmp/project"])
                .unwrap();
        assert_eq!(cli.format, OutputFormat::Json);

        let cli = Cli::try_parse_from([
            "schedulingctl",
            "init",
            "/tmp/project",
            "--template",
            "standalone-exact-time",
        ])
        .unwrap();
        let Command::Init(args) = cli.command else {
            panic!("expected init")
        };
        assert_eq!(args.template, "standalone-exact-time");

        for command in ["test", "explain"] {
            let cli = Cli::try_parse_from(["schedulingctl", command, "/tmp/project"]).unwrap();
            match command {
                "test" => assert!(matches!(cli.command, Command::Test(_))),
                _ => assert!(matches!(cli.command, Command::Explain(_))),
            }
        }
        // `package` writes a new directory or plans one, never both and
        // never beside the project.
        assert!(Cli::try_parse_from(["schedulingctl", "package", "/tmp/project"]).is_err());
        assert!(Cli::try_parse_from([
            "schedulingctl",
            "package",
            "/tmp/project",
            "--output",
            "/tmp/package",
            "--dry-run",
        ])
        .is_err());
        let Command::Package(args) = Cli::try_parse_from([
            "schedulingctl",
            "package",
            "/tmp/project",
            "--output",
            "/tmp/package",
            "--revision",
            "change 42",
        ])
        .unwrap()
        .command
        else {
            panic!("expected package")
        };
        assert_eq!(args.output, Some(PathBuf::from("/tmp/package")));
        assert_eq!(args.revision.as_deref(), Some("change 42"));
        let Command::Package(args) =
            Cli::try_parse_from(["schedulingctl", "package", "/tmp/project", "--dry-run"])
                .unwrap()
                .command
        else {
            panic!("expected package")
        };
        assert!(args.dry_run && args.output.is_none());

        let cli = Cli::try_parse_from([
            "schedulingctl",
            "records",
            "apply",
            "--runtime-config",
            "/runtime.yaml",
            "/records.yaml",
        ])
        .unwrap();
        let Command::Records(RecordsArgs {
            command: RecordsCommand::Apply(args),
        }) = cli.command
        else {
            panic!("expected records apply")
        };
        assert_eq!(args.config, PathBuf::from("/runtime.yaml"));
        assert_eq!(args.records, PathBuf::from("/records.yaml"));

        assert!(Cli::try_parse_from(["schedulingctl", "records"]).is_err());
        assert!(
            Cli::try_parse_from(["schedulingctl", "records", "apply", "/runtime.yaml"]).is_err()
        );

        let cli = Cli::try_parse_from([
            "schedulingctl",
            "intents",
            "--runtime-config",
            "/runtime.yaml",
        ])
        .unwrap();
        let Command::Intents(args) = cli.command else {
            panic!("expected intents")
        };
        assert_eq!(args.config, PathBuf::from("/runtime.yaml"));
        assert_eq!(args.limit, 50);

        let cli = Cli::try_parse_from([
            "schedulingctl",
            "intents",
            "--runtime-config",
            "/runtime.yaml",
            "--limit",
            "10",
        ])
        .unwrap();
        let Command::Intents(args) = cli.command else {
            panic!("expected intents")
        };
        assert_eq!(args.limit, 10);

        for limit in ["0", "-1", "201", "9223372036854775808"] {
            assert!(
                Cli::try_parse_from([
                    "schedulingctl",
                    "intents",
                    "--runtime-config",
                    "/runtime.yaml",
                    "--limit",
                    limit,
                ])
                .is_err(),
                "{limit} must be refused before the database is opened"
            );
        }

        assert!(Cli::try_parse_from(["schedulingctl", "intents"]).is_err());

        assert!(Cli::try_parse_from([
            "schedulingctl",
            "init",
            "--template",
            "standalone-exact-time"
        ])
        .is_err());
        assert!(Cli::try_parse_from(["schedulingctl", "check"]).is_err());
    }

    #[test]
    fn every_template_initializes_checks_tests_and_explains_green() {
        for template in [
            "standalone-exact-time",
            "standalone-arrival-window",
            "resource-reservations",
        ] {
            let root = tempfile::tempdir().unwrap();
            let project = root.path().join("project");
            let project_string = project.to_str().unwrap().to_owned();

            let (exit, report, stderr) =
                run_json(&["init", &project_string, &format!("--template={template}")]);
            assert_eq!(exit, ExitCode::SUCCESS, "{template}");
            assert!(stderr.is_empty());
            assert_eq!(report["command"], "init");

            let (exit, check, stderr) = run_json(&["check", &project_string]);
            assert_eq!(exit, ExitCode::SUCCESS, "{template}");
            assert!(stderr.is_empty());
            assert_eq!(check["status"], "complete", "{check}");

            let (exit, test, stderr) = run_json(&["test", &project_string]);
            assert_eq!(exit, ExitCode::SUCCESS, "{template}");
            assert!(stderr.is_empty());
            assert!(
                test["fixtures"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|fixture| fixture["status"] == "passed"),
                "{test}"
            );

            let (exit, explain, stderr) = run_json(&["explain", &project_string]);
            assert_eq!(exit, ExitCode::SUCCESS, "{template}");
            assert!(stderr.is_empty());
            assert!(explain["policyDigest"]
                .as_str()
                .unwrap()
                .starts_with("sha256:"));
        }
    }

    #[test]
    fn explain_cli_reports_authored_window_order_in_json_and_human_output() {
        let (_root, project) = initialized("standalone-arrival-window");
        let records_path = project.join(registry_scheduling_core::SCHEDULING_RECORDS_FILE);
        let original = std::fs::read_to_string(&records_path).unwrap();
        let (header, rest) = original
            .split_once("  - id: household-morning-window\n")
            .unwrap();
        let (morning_body, afternoon_body) = rest
            .split_once("  - id: household-afternoon-window\n")
            .unwrap();
        let reordered = format!(
            "{header}  - id: household-afternoon-window\n{afternoon_body}\n  - id: household-morning-window\n{morning_body}"
        );
        std::fs::write(&records_path, reordered).unwrap();
        let project_string = project.to_str().unwrap();

        let (exit, report, stderr) = run_json(&["explain", project_string]);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(stderr.is_empty());
        let ids: Vec<&str> = report["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|window| window["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            ["household-afternoon-window", "household-morning-window"]
        );

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(
            ["schedulingctl", "explain", project_string],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(stderr.is_empty());
        let text = String::from_utf8(stdout).unwrap();
        let windows_line = text
            .lines()
            .find(|line| line.starts_with("windows: "))
            .unwrap_or_else(|| panic!("missing windows line: {text}"));
        let afternoon_pos = windows_line
            .find("household-afternoon-window")
            .expect("afternoon window in human explain");
        let morning_pos = windows_line
            .find("household-morning-window")
            .expect("morning window in human explain");
        assert!(
            afternoon_pos < morning_pos,
            "human explain should preserve authored window order: {windows_line}"
        );
    }

    /// Break the exact-time template's first opening clock, a value outside
    /// its `HH:MM` grammar.
    fn malformed_clock(project: &Path) {
        let policy_path = project.join(AUTHORED_POLICY_FILE);
        let broken = std::fs::read_to_string(&policy_path).unwrap().replacen(
            "startTime: \"09:00\"",
            "startTime: \"9:00\"",
            1,
        );
        std::fs::write(&policy_path, broken).unwrap();
    }

    /// A refused check reports every diagnostic at its position, in the
    /// shared envelope with the files it read, and exits one whether or not
    /// warnings are denied: every finding is an error.
    #[test]
    fn a_refused_check_reports_its_diagnostics_and_exits_one() {
        let (_root, project) = initialized("standalone-exact-time");
        malformed_clock(&project);
        for deny in [false, true] {
            let mut arguments = vec!["check", project.to_str().unwrap()];
            if deny {
                arguments.push("--deny-warnings");
            }
            let (exit, report, stderr) = run_json(&arguments);
            assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
            assert!(stderr.is_empty());
            assert_eq!(report["status"], "domain-refusal");
            assert_eq!(report["filesChecked"], 5);
            let diagnostics = report["diagnostics"].as_array().unwrap();
            assert_eq!(diagnostics.len(), 1, "{report}");
            assert_eq!(
                diagnostics[0]["path"],
                "/openings/bangkok-counter-hours/startTime"
            );
            assert_eq!(diagnostics[0]["severity"], "error");
            assert!(diagnostics[0]["source"]["line"].as_u64().is_some());
            // The diagnostic names the rule, never the refused value.
            assert!(!report.to_string().contains("9:00\""), "{report}");
        }
    }

    /// A malformed policy has no business running fixtures against it:
    /// `test` refuses the same way `check` does, before it replays anything.
    #[test]
    fn a_malformed_value_refuses_test_without_running_fixtures() {
        let (_root, project) = initialized("standalone-exact-time");
        malformed_clock(&project);
        let (exit, report, stderr) = run_json(&["test", project.to_str().unwrap()]);
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert!(stderr.is_empty());
        assert_eq!(report["status"], "domain-refusal");
        assert!(report.get("fixtures").is_none(), "{report}");
        assert_eq!(
            report["diagnostics"][0]["path"],
            "/openings/bangkok-counter-hours/startTime"
        );
    }

    /// A reschedule target no claim carries is an authoring error the
    /// report names by member, never by the configured value.
    #[test]
    fn an_unknown_reschedule_target_is_reported_without_its_value() {
        let (_root, project) = initialized("standalone-exact-time");
        let fixture_path = project.join("fixtures/counter-stations.yaml");
        let edited = std::fs::read_to_string(&fixture_path).unwrap().replacen(
            "      policyRevision: 1\n",
            "      policyRevision: 1\n      rescheduleOf: private/secret-marker\n",
            1,
        );
        std::fs::write(&fixture_path, edited).unwrap();
        let (exit, report, stderr) = run_json(&["test", project.to_str().unwrap()]);
        assert_ne!(exit, ExitCode::SUCCESS);
        let output = format!("{report}{}", String::from_utf8_lossy(&stderr));
        assert!(!output.contains("secret-marker"), "{output}");
        assert!(output.contains("rescheduleOf"), "{output}");
    }

    #[test]
    fn a_failing_fixture_case_is_reported_and_exits_nonzero() {
        let (_root, project) = initialized("standalone-exact-time");
        let fixture_path = project.join("fixtures/counter-stations.yaml");
        let broken = std::fs::read_to_string(&fixture_path).unwrap().replacen(
            "code: booking.duplicate-active",
            "code: capacity.exhausted",
            1,
        );
        std::fs::write(&fixture_path, broken).unwrap();
        let (exit, report, stderr) = run_json(&["test", project.to_str().unwrap()]);
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert!(stderr.is_empty());
        // The exit code already says this refused; the JSON must agree.
        assert_eq!(report["ok"], false);
        assert_eq!(report["status"], "domain-refusal");
        assert_eq!(report["outcome"], "failed");
        assert_eq!(
            report["diagnostics"][0]["code"],
            "schedulingctl.test.fixtures-failed"
        );
        assert_eq!(report["diagnostics"][0]["artifact"], "scheduling-project");
        assert_eq!(report["diagnostics"][0]["path"], "$.fixtures");
        let fixtures = report["fixtures"].as_array().unwrap();
        let counter = fixtures
            .iter()
            .find(|fixture| fixture["name"] == "counter-stations")
            .unwrap();
        assert_eq!(counter["status"], "failed");
        let case = counter["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "same-key-retry-is-refused")
            .unwrap();
        assert_eq!(case["status"], "fail");
        // A failing case prints what the fixture expected and what actually
        // happened side by side, so a mismatch is legible without opening
        // the fixture file.
        let detail = case["detail"].as_str().unwrap();
        assert!(detail.contains("expected"), "{detail}");
        assert!(detail.contains("capacity.exhausted"), "{detail}");
        assert!(detail.contains("booking.duplicate-active"), "{detail}");

        let mut stdout = Vec::new();
        main_entry_from(
            ["schedulingctl", "test", project.to_str().unwrap()],
            &mut stdout,
            &mut Vec::new(),
        );
        let text = String::from_utf8(stdout).unwrap();
        let failures: Vec<&str> = text
            .lines()
            .filter(|line| line.starts_with("failed: "))
            .collect();
        assert_eq!(
            failures,
            [format!(
                "failed: fixtures/counter-stations.yaml: same-key-retry-is-refused: {detail}"
            )],
            "{text}"
        );
        assert!(text.contains(" passed, 1 failed\n"), "{text}");
        assert!(!text.contains("\"cases\""), "{text}");
    }

    #[test]
    fn a_fixture_naming_an_unknown_problem_code_is_refused_at_its_position() {
        let (_root, project) = initialized("standalone-exact-time");
        let fixture_path = project.join("fixtures/counter-stations.yaml");
        let broken = std::fs::read_to_string(&fixture_path).unwrap().replacen(
            "code: booking.duplicate-active",
            "code: not-a-problem-code",
            1,
        );
        std::fs::write(&fixture_path, broken).unwrap();
        for command in ["check", "test"] {
            let (exit, report, stderr) = run_json(&[command, project.to_str().unwrap()]);
            assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
            assert!(stderr.is_empty());
            let diagnostics = report["diagnostics"].as_array().unwrap();
            assert_eq!(diagnostics.len(), 1, "{report}");
            let diagnostic = &diagnostics[0];
            for field in [
                "severity",
                "code",
                "artifact",
                "path",
                "message",
                "suggestedAction",
                "source",
            ] {
                assert!(diagnostic.get(field).is_some(), "missing {field}");
            }
            assert!(diagnostic["path"]
                .as_str()
                .unwrap()
                .ends_with("/expect/code"));
            assert!(diagnostic["source"]["file"]
                .as_str()
                .unwrap()
                .ends_with("counter-stations.yaml"));
            assert!(
                !report.to_string().contains("not-a-problem-code"),
                "{report}"
            );
        }
    }

    #[test]
    fn usage_json_has_the_common_diagnostic_fields_and_exit_two() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(
            ["schedulingctl", "--format", "json", "check"],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, ExitCode::from(2));
        assert!(stderr.is_empty());
        let report: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(report["command"], "usage");
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["artifact"], "command-arguments");
        for field in [
            "severity",
            "code",
            "artifact",
            "path",
            "message",
            "suggestedAction",
        ] {
            assert!(diagnostic.get(field).is_some(), "missing {field}");
        }

        stdout.clear();
        let exit = main_entry_from(["schedulingctl", "check"], &mut stdout, &mut stderr);
        assert_eq!(exit, ExitCode::from(2));
        assert!(stdout.is_empty());
        assert!(!stderr.is_empty());
    }

    #[test]
    fn a_missing_project_is_an_operational_failure_on_the_selected_channel() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("missing").to_str().unwrap().to_owned();
        let (exit, report, stderr) = run_json(&["check", &missing]);
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
        assert!(stderr.is_empty());
        assert_eq!(report["diagnostics"][0]["code"], "schedulingctl.io-failure");
        // The failure names the path and the operating system's reason
        // instead of a generic placeholder that could be any I/O failure.
        let message = report["diagnostics"][0]["message"].as_str().unwrap();
        assert!(message.contains(&missing), "{message}");
        assert!(
            message.to_lowercase().contains("no such file or directory"),
            "{message}"
        );

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(
            ["schedulingctl", "check", missing.as_str()],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
        assert!(stdout.is_empty());
        let text = String::from_utf8_lossy(&stderr);
        assert!(
            text.starts_with(
                "schedulingctl check refused the input.\nerror[schedulingctl.io-failure]"
            ),
            "{text}"
        );
        assert!(text.ends_with("1 error, 0 warnings\n"), "{text}");
    }

    #[test]
    fn text_reports_render_the_lead_the_proof_boundary_and_findings() {
        let (_root, project) = initialized("standalone-exact-time");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(
            ["schedulingctl", "test", project.to_str().unwrap()],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(stderr.is_empty());
        let text = String::from_utf8(stdout).unwrap();
        assert!(text.starts_with("Offline synthetic fixtures passed."));
        assert!(text.contains("proofBoundary: offline-synthetic"));
        assert!(text.contains("productionClosure: false"));
        assert!(text.contains("networkAccess: false"));

        let mut stdout = Vec::new();
        let exit = main_entry_from(
            ["schedulingctl", "check", project.to_str().unwrap()],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, ExitCode::SUCCESS);
        let text = String::from_utf8(stdout).unwrap();
        assert!(text.starts_with("Authoring check passed."));
        // Nested report objects render as compact JSON, and the files the
        // check read close the report.
        assert!(text.contains("\"projectId\":\"registry-updates\""));
        assert!(
            text.ends_with("0 errors, 0 warnings in 5 files\n"),
            "{text}"
        );

        // A refused check writes its diagnostics to stderr as the reader
        // renders them, each with its position and next step.
        malformed_clock(&project);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(
            ["schedulingctl", "check", project.to_str().unwrap()],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert!(stdout.is_empty());
        let text = String::from_utf8(stderr).unwrap();
        assert!(
            text.starts_with("schedulingctl check refused the input.\nerror["),
            "{text}"
        );
        assert!(text.contains("scheduling.yaml:"), "{text}");
        assert!(
            text.contains(" /openings/bangkok-counter-hours/startTime\n"),
            "{text}"
        );
        assert!(text.contains("\n  next: "), "{text}");
        assert!(text.ends_with("1 error, 0 warnings in 5 files\n"), "{text}");
    }

    #[test]
    fn check_help_names_the_runtime_configuration_file() {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let exit = main_entry_from(
            ["schedulingctl", "check", "--help"],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, ExitCode::SUCCESS);
        let help = String::from_utf8(stdout).unwrap().replace("\n  ", " ");
        assert!(
            help.contains("--runtime-config <FILE>") && help.contains("Runtime configuration file"),
            "{help}"
        );
    }

    #[test]
    fn package_writes_a_package_the_runtime_verifies_and_refuses_replacement() {
        let (root, project) = initialized("standalone-exact-time");
        let output = root.path().join("package");
        let (exit, report, stderr) = run_json(&[
            "package",
            project.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ]);
        assert_eq!(exit, ExitCode::SUCCESS, "{report}");
        assert!(stderr.is_empty());
        assert_eq!(report["command"], "package");
        assert_eq!(report["dryRun"], false);
        assert_eq!(report["revision"], Value::Null);
        assert_eq!(report["files"][0]["path"], "scheduling.yaml");
        assert_eq!(report["files"].as_array().unwrap().len(), 1);
        assert_eq!(report["runtimeConfigurationIncluded"], false);
        assert_eq!(report["secretsIncluded"], false);
        assert!(report.get("policyDigest").is_none(), "{report}");
        // The package digest is the digest of SHA256SUMS, the file the
        // runtime verifies the package against.
        let sums = std::fs::read(output.join("SHA256SUMS")).unwrap();
        assert_eq!(
            report["packageDigest"],
            registry_platform_config::sha256_uri(&sums)
        );
        let verified = registry_scheduling::config::verify_scheduling_package(
            &registry_platform_config::PackageConfig {
                root: output.clone(),
                expected_digest: None,
            },
        )
        .expect("the runtime verifies the written package");
        assert_eq!(verified.digest(), report["packageDigest"]);
        assert_eq!(
            std::fs::read(output.join("scheduling.yaml")).unwrap(),
            std::fs::read(project.join("scheduling.yaml")).unwrap()
        );
        assert!(!project.join("SHA256SUMS").exists());

        // A dry run reports the digest the written package carries.
        let (exit, planned, _) = run_json(&["package", project.to_str().unwrap(), "--dry-run"]);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert_eq!(planned["dryRun"], true);
        assert_eq!(planned["packageDigest"], report["packageDigest"]);

        // Packaging the same project twice gives the same digest; a revision
        // is covered by it.
        let again = root.path().join("again");
        let (_, repeated, _) = run_json(&[
            "package",
            project.to_str().unwrap(),
            "--output",
            again.to_str().unwrap(),
        ]);
        assert_eq!(repeated["packageDigest"], report["packageDigest"]);
        let revised = root.path().join("revised");
        let (_, revised_report, _) = run_json(&[
            "package",
            project.to_str().unwrap(),
            "--output",
            revised.to_str().unwrap(),
            "--revision",
            "change 42",
        ]);
        assert_eq!(revised_report["revision"], "change 42");
        assert_ne!(revised_report["packageDigest"], report["packageDigest"]);

        // A package is written once: an existing output is refused.
        let (exit, report, stderr) = run_json(&[
            "package",
            project.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ]);
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert!(stderr.is_empty());
        let message = report["diagnostics"][0]["message"].as_str().unwrap();
        assert!(message.contains("schedulingctl package"), "{message}");
    }

    #[test]
    fn package_refuses_a_policy_that_fails_its_checks_and_writes_nothing() {
        let (_root, project) = initialized("standalone-exact-time");
        malformed_clock(&project);
        let output = project.with_file_name("package");
        let (exit, report, stderr) = run_json(&[
            "package",
            project.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ]);
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert!(stderr.is_empty());
        assert_eq!(
            report["diagnostics"][0]["path"],
            "/openings/bangkok-counter-hours/startTime"
        );
        assert!(!output.exists());
    }

    #[test]
    fn an_authored_policy_carrying_an_environment_expression_is_refused() {
        let (_root, project) = initialized("standalone-exact-time");
        let policy_path = project.join(AUTHORED_POLICY_FILE);
        let policy = std::fs::read_to_string(&policy_path).unwrap();
        let (line, _) = policy
            .lines()
            .find_map(|line| {
                line.trim_start()
                    .strip_prefix("because: ")
                    .map(|v| (line, v))
            })
            .expect("the template states a reason");
        let indent = &line[..line.len() - line.trim_start().len()];
        std::fs::write(
            &policy_path,
            policy.replacen(line, &format!("{indent}because: ${{REASON}}"), 1),
        )
        .unwrap();
        let (exit, report, _) = run_json(&["check", project.to_str().unwrap()]);
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert_eq!(
            report["diagnostics"][0]["path"],
            "/offerings/registry-update-30/because"
        );
        let message = report["diagnostics"][0]["message"].as_str().unwrap();
        assert!(message.contains("runtime.yaml only"), "{message}");
    }

    #[test]
    fn runtime_configuration_and_store_failures_map_to_their_own_diagnostics() {
        let config_error = anyhow::Error::new(RuntimeConfigError::InvalidApiVersion);
        let (exit, diagnostic) = classify_failure(&config_error);
        assert_eq!(exit, DOMAIN_REFUSAL_EXIT);
        assert_eq!(
            diagnostic["code"],
            "schedulingctl.runtime-configuration.invalid"
        );
        assert_eq!(diagnostic["artifact"], "runtime-configuration");

        let authored_error = anyhow::anyhow!("the authored policy is refused");
        let (exit, diagnostic) = classify_failure(&authored_error);
        assert_eq!(exit, DOMAIN_REFUSAL_EXIT);
        assert_eq!(diagnostic["code"], "schedulingctl.refused");
        assert_eq!(diagnostic["artifact"], "scheduling-project");

        let store_error = anyhow::Error::new(StoreError::Configuration).context("connecting");
        let (exit, diagnostic) = classify_failure(&store_error);
        assert_eq!(exit, OPERATIONAL_FAILURE_EXIT);
        assert_eq!(diagnostic["code"], "schedulingctl.store-unavailable");
        assert_eq!(diagnostic["artifact"], "database");
        for field in [
            "severity",
            "code",
            "artifact",
            "path",
            "message",
            "suggestedAction",
        ] {
            assert!(diagnostic.get(field).is_some(), "missing {field}");
        }
    }

    /// The exact-time template's runtime example, with its package root set
    /// to a package of `project` and its state root to `root`, written to
    /// `root/runtime.yaml`.
    fn runtime_config(root: &Path, project: &Path) -> PathBuf {
        let package = root.join("package");
        project::package(project, &package, None).unwrap();
        let text = std::fs::read_to_string(project.join("runtime.example.yaml"))
            .unwrap()
            .replace(
                "/srv/registry-scheduling/package",
                package.to_str().unwrap(),
            )
            .replace("/var/lib/registry-scheduling", root.to_str().unwrap());
        let path = root.join("runtime.yaml");
        std::fs::write(&path, text).unwrap();
        path
    }

    /// `check --runtime-config` reads the runtime file beside the project,
    /// offline, and refuses it with the project's files still counted.
    #[test]
    fn check_reads_a_runtime_file_beside_the_project() {
        let (root, project) = initialized("standalone-exact-time");
        let runtime = runtime_config(root.path(), &project);
        let project = project.to_str().unwrap();
        let runtime_text = std::fs::read_to_string(&runtime).unwrap();
        let runtime = runtime.to_str().unwrap();

        let (exit, report, stderr) = run_json(&["check", project, "--runtime-config", runtime]);
        assert_eq!(exit, ExitCode::SUCCESS, "{report}");
        assert!(stderr.is_empty());
        assert_eq!(report["status"], "complete");
        assert_eq!(report["filesChecked"], 6);
        assert_eq!(report["runtimeConfig"], runtime);
        assert_eq!(report["diagnostics"], json!([]));

        std::fs::write(
            runtime,
            runtime_text.replace(
                "database:\n",
                "database:\n  transport: private-network-plaintext\n",
            ),
        )
        .unwrap();
        let (exit, report, _) = run_json(&[
            "check",
            project,
            "--runtime-config",
            runtime,
            "--deny-warnings",
            "--posture",
            "development",
        ]);
        assert_eq!(exit, ExitCode::SUCCESS, "{report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| {
                    finding["code"] == "platform.posture.database-private-plaintext"
                        && finding["severity"] == "warning"
                }),
            "{report}"
        );

        std::fs::write(
            runtime,
            runtime_text.replacen("retention:\n", "retention:\n  stray: 1\n", 1),
        )
        .unwrap();
        let (exit, report, stderr) = run_json(&["check", project, "--runtime-config", runtime]);
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert!(stderr.is_empty());
        assert_eq!(report["status"], "domain-refusal");
        assert_eq!(report["filesChecked"], 6);
        assert_eq!(report["diagnostics"][0]["path"], "/retention/stray");
        assert_eq!(report["diagnostics"][0]["source"]["file"], runtime);

        // A runtime file that cannot be read is an operational failure.
        let missing = root.path().join("missing.yaml");
        let (exit, report, _) = run_json(&[
            "check",
            project,
            "--runtime-config",
            missing.to_str().unwrap(),
        ]);
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
        assert_eq!(report["status"], "operational-failure");
    }

    #[test]
    fn the_compose_mount_policy_is_listed_by_check_and_recorded_for_startup() {
        let (root, project) = initialized("standalone-exact-time");
        let runtime = runtime_config(root.path(), &project);
        let text = std::fs::read_to_string(&runtime).unwrap();
        let providers = "secretProviders:\n  file:\n";
        assert!(text.contains(providers), "{text}");
        std::fs::write(
            &runtime,
            text.replacen(
                providers,
                &format!("{providers}    mountPolicy: compose-native\n"),
                1,
            ),
        )
        .unwrap();
        let (exit, report, _) = run_json(&[
            "check",
            project.to_str().unwrap(),
            "--runtime-config",
            runtime.to_str().unwrap(),
        ]);
        assert_eq!(exit, ExitCode::SUCCESS, "{report}");
        assert!(
            report["explicitProductionSettings"]
                .as_array()
                .unwrap()
                .iter()
                .any(
                    |line| line["code"] == "platform.posture.compose-native-secret-mount"
                        && line["pointer"] == "/secretProviders/file/mountPolicy"
                ),
            "{report}"
        );
        // Startup logs every setting the loaded posture records.
        let config = registry_scheduling::config::RuntimeConfig::load(
            &runtime,
            registry_scheduling::config::DEFAULT_POSTURE,
        )
        .expect("the runtime file loads");
        assert!(config
            .posture_report()
            .explicit_setting_notices()
            .iter()
            .any(|notice| notice
                .contains("compose-native-secret-mount at /secretProviders/file/mountPolicy")));
    }

    /// `check --runtime-config` lists the settings the file states on purpose
    /// as facts for a reviewer. They never change the verdict.
    #[test]
    fn check_lists_the_explicit_production_settings_the_runtime_states() {
        let (root, project) = initialized("standalone-exact-time");
        let runtime = runtime_config(root.path(), &project);
        let project = project.to_str().unwrap();
        let runtime_text = std::fs::read_to_string(&runtime).unwrap();
        let runtime = runtime.to_str().unwrap();

        let (exit, report, _) = run_json(&["check", project, "--runtime-config", runtime]);
        assert_eq!(exit, ExitCode::SUCCESS, "{report}");
        assert_eq!(report["explicitProductionSettings"], json!([]));

        let marker = "        allowedClients: [scheduling-booking-agent]\n";
        assert!(runtime_text.contains(marker), "{runtime_text}");
        std::fs::write(
            runtime,
            runtime_text.replace(
                marker,
                &format!("{marker}        accessTokenType: JWT\n        scopeClaim: scp\n"),
            ),
        )
        .unwrap();
        let (exit, report, _) = run_json(&["check", project, "--runtime-config", runtime]);
        assert_eq!(exit, ExitCode::SUCCESS, "{report}");
        let settings = report["explicitProductionSettings"].as_array().unwrap();
        let listed: Vec<(&str, &str)> = settings
            .iter()
            .map(|line| {
                (
                    line["code"].as_str().unwrap(),
                    line["pointer"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                (
                    "platform.posture.jwt-access-token",
                    "/authentication/oidc/issuers/main/accessTokenType"
                ),
                (
                    "platform.posture.scope-claim",
                    "/authentication/oidc/issuers/main/scopeClaim"
                ),
            ]
        );
        assert!(settings.iter().all(|line| line["line"].is_u64()));
        assert!(settings.iter().all(|line| line["file"] == json!(runtime)));
        // A setting is a fact for the reviewer, never a finding.
        assert_eq!(report["diagnostics"], json!([]));

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(
            [
                "schedulingctl",
                "check",
                project,
                "--runtime-config",
                runtime,
            ]
            .map(OsString::from),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, ExitCode::SUCCESS);
        let text = String::from_utf8(stdout).unwrap();
        assert!(
            text.contains(
                "Explicit production setting platform.posture.jwt-access-token at /authentication/oidc/issuers/main/accessTokenType."
            ),
            "{text}"
        );
    }

    #[test]
    fn a_check_writes_the_explicit_production_settings_after_the_posture_even_when_refused() {
        let (root, project) = initialized("standalone-exact-time");
        let runtime = runtime_config(root.path(), &project);
        let project = project.to_str().unwrap();
        let text = std::fs::read_to_string(&runtime).unwrap();
        let marker = "        allowedClients: [scheduling-booking-agent]\n";
        assert!(text.contains(marker), "{text}");
        let stating = text.replace(marker, &format!("{marker}        accessTokenType: JWT\n"));
        let runtime = runtime.to_str().unwrap();

        let after_posture = |raw: &str| {
            assert_eq!(
                raw.matches("\"explicitProductionSettings\"").count(),
                1,
                "{raw}"
            );
            let posture = raw.find("\"posture\"").expect("a posture member");
            let settings = raw
                .find("\"explicitProductionSettings\"")
                .expect("the settings member");
            assert!(posture < settings, "{raw}");
        };
        let raw_check = || {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let exit = main_entry_from(
                [
                    "schedulingctl",
                    "--format=json",
                    "check",
                    project,
                    "--runtime-config",
                    runtime,
                ]
                .map(OsString::from),
                &mut stdout,
                &mut stderr,
            );
            (exit, String::from_utf8(stdout).unwrap())
        };

        std::fs::write(runtime, &stating).unwrap();
        let (exit, raw) = raw_check();
        assert_eq!(exit, ExitCode::SUCCESS, "{raw}");
        after_posture(&raw);

        // A refused file that states a setting still lists it.
        // A relative audit path is a rule the loaded file breaks, so the
        // refusal still has settings to list.
        let audit_path = format!("  path: {}/audit.ndjson", root.path().display());
        assert!(stating.contains(&audit_path), "{stating}");
        std::fs::write(
            runtime,
            stating.replace(&audit_path, "  path: audit.ndjson"),
        )
        .unwrap();
        let (exit, raw) = raw_check();
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{raw}");
        after_posture(&raw);
        let report: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(report["ok"], false, "{raw}");
        assert_eq!(
            report["explicitProductionSettings"][0]["code"], "platform.posture.jwt-access-token",
            "{raw}"
        );

        // A setting the product refuses outright is a refusal, never a stated
        // production setting.
        std::fs::write(
            runtime,
            text.replace(
                "allowedClients: [scheduling-booking-agent]",
                "allowedClients: unrestricted",
            ),
        )
        .unwrap();
        let (exit, raw) = raw_check();
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{raw}");
        assert!(
            raw.contains("scheduling.runtime.allowed-clients-required"),
            "{raw}"
        );
        assert!(
            !raw.contains("platform.posture.unrestricted-clients"),
            "{raw}"
        );
    }

    /// A records document that does not hold together is refused at its
    /// positions before any connection is opened: the write path never
    /// reaches the database with a document the store would reject mid-swap.
    #[test]
    fn records_apply_refuses_an_invalid_document_before_touching_a_database() {
        let (root, project) = initialized("standalone-exact-time");
        let config_path = runtime_config(root.path(), &project);
        let records_path = root.path().join("records.yaml");
        std::fs::write(
            &records_path,
            "apiVersion: id.registrystack.org/formats/scheduling/records/v1alpha1\n\
             kind: SchedulingRecords\n\
             locations:\n  bangkok-counter:\n    timezone: Asia/Nowhere\n",
        )
        .unwrap();
        let (exit, report, stderr) = run_json(&[
            "records",
            "apply",
            "--runtime-config",
            config_path.to_str().unwrap(),
            records_path.to_str().unwrap(),
        ]);
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert!(stderr.is_empty());
        assert_eq!(report["command"], "records apply");
        assert_eq!(report["status"], "domain-refusal");
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["path"], "/locations/bangkok-counter/timezone");
        assert_eq!(diagnostic["code"], "scheduling.records.unknown-timezone");
        assert_eq!(diagnostic["source"]["line"], 5);
        assert!(!report.to_string().contains("Asia/Nowhere"), "{report}");
    }

    #[test]
    fn records_apply_refuses_cross_collection_id_collisions_before_database() {
        let (root, project) = initialized("standalone-exact-time");
        let config_path = runtime_config(root.path(), &project);
        let records_path = root.path().join("records.yaml");
        std::fs::write(
            &records_path,
            "apiVersion: id.registrystack.org/formats/scheduling/records/v1alpha1\n\
             kind: SchedulingRecords\n\
             locations:\n  bangkok-counter:\n    timezone: Asia/Bangkok\n\
             pools:\n  service-pool:\n    members:\n      station-1:\n        available: true\n\
             \x20 reserve-pool:\n    members:\n      station_1:\n        available: true\n\
             windows:\n  - id: service_pool\n    revision: 1\n    offering: missing-arrival-offering\n\
             \x20   location: bangkok-counter\n    start: 2026-10-10T01:00:00Z\n\
             \x20   end: 2026-10-10T02:00:00Z\n    units: 1\n    unitsPolicy:\n\
             \x20     type: fixed\n      units: 1\n      because: One party uses one unit.\n\
             \x20   because: A published test window.\n",
        )
        .unwrap();
        let (exit, report, stderr) = run_json(&[
            "records",
            "apply",
            "--runtime-config",
            config_path.to_str().unwrap(),
            records_path.to_str().unwrap(),
        ]);
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert!(stderr.is_empty());
        assert_eq!(report["command"], "records apply");
        assert_eq!(report["status"], "domain-refusal");

        for (code, path, related) in [
            (
                "scheduling.records.supply-id-collision",
                "/windows/0/id",
                "/pools/service-pool",
            ),
            (
                "scheduling.records.pool-member-id-collision",
                "/pools/service-pool/members/station-1",
                "/pools/reserve-pool/members/station_1",
            ),
        ] {
            let diagnostic = report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .find(|diagnostic| diagnostic["code"] == code)
                .unwrap_or_else(|| panic!("missing {code}: {report}"));
            assert_eq!(diagnostic["path"], path);
            assert_eq!(diagnostic["related"][0]["path"], related);
            assert_eq!(diagnostic["source"]["file"], records_path.to_str().unwrap());
        }
    }
}
