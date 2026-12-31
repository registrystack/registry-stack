// SPDX-License-Identifier: Apache-2.0
mod deadline;
#[cfg(test)]
mod fixture_tests;
mod identity;
mod junit;
mod project;
mod project_types;
mod provider_add;
mod provider_pair;
mod provider_refresh;
mod provision;
mod report;
#[cfg(feature = "schema")]
pub mod schema;
mod templates;
use anyhow::Result;
use clap::{ArgGroup, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use registry_platform_config::{declared, DeclaredPosture, Posture};
use registry_rstack_dev::selected_binary::{resolve_managed, HelperSpec};
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    fmt,
    io::{self, Write},
    path::PathBuf,
    process::{Command as ProcessCommand, ExitCode, ExitStatus},
};
#[derive(Debug, Parser)]
#[command(name="caseworkctl",version=registry_platform_buildinfo::DISPLAY_VERSION,about="Compile and operate bounded review policies")]
struct Cli {
    /// Write human diagnostics and reports, one typed JSON report, or JUnit XML for test.
    #[arg(long, value_enum, global = true, default_value_t)]
    format: OutputFormat,
    #[command(subcommand)]
    command: Command,
}
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum OutputFormat {
    #[default]
    Human,
    Json,
    Junit,
}
#[derive(Debug, Subcommand)]
enum Command {
    /// Run the production Casework service with the selected runtime.
    Serve(ServeArgs),
    /// Create a standalone or source-backed ReviewPolicy project.
    Init {
        /// Declared posture: development or production. Unset means production.
        #[arg(long, value_name = "POSTURE")]
        posture: Option<String>,
        /// New project directory; existing destinations are never overwritten.
        #[arg(value_name = "DIRECTORY")]
        project: PathBuf,
        /// Starter to create.
        #[arg(long, default_value = "standalone-decision", value_parser = templates::TEMPLATE_NAMES)]
        template: String,
        #[command(flatten)]
        deadline: deadline::DeadlineArgs,
    },
    /// Validate policy, closed context schemas and required provider capabilities offline.
    Check(CheckArgs),
    /// Explain pinned policy, context custody, staffing, refusals and recovery.
    Explain(ProjectArgs),
    /// Exercise bounded review context fixtures offline.
    Test(TestArgs),
    /// Generate policy bindings and context/request/task/result TypeScript and Python types.
    Types {
        /// Declared posture: development or production. Unset means production.
        #[arg(long, value_name = "POSTURE")]
        posture: Option<String>,
        /// Existing authored Casework project directory.
        #[arg(value_name = "PROJECT")]
        project: PathBuf,
        /// Directory for generated TypeScript and Python contracts.
        #[arg(long, value_name = "DIRECTORY")]
        output: PathBuf,
    },
    /// Write configuration derived from the project and its runtime file.
    Generate {
        #[command(subcommand)]
        command: GenerateCommand,
    },
    /// Create approval projects and pair context providers with native producer exports.
    Provider {
        #[command(subcommand)]
        command: ProviderCommand,
    },
    /// Report the one review lifecycle.
    Lifecycle {
        /// Declared posture: development or production. Unset means production.
        #[arg(long, value_name = "POSTURE")]
        posture: Option<String>,
    },
    /// Package the policy and its exact local schema and provider dependency closure.
    #[command(group(ArgGroup::new("package_output").required(true).multiple(false).args(["output", "dry_run"])))]
    Package {
        /// Declared posture: development or production. Unset means production.
        #[arg(long, value_name = "POSTURE")]
        posture: Option<String>,
        /// Existing authored Casework project directory.
        #[arg(value_name = "PROJECT")]
        project: PathBuf,
        /// New directory for the exact package closure; required unless --dry-run.
        #[arg(long, value_name = "DIRECTORY")]
        output: Option<PathBuf>,
        /// One printable source revision recorded in the package.
        #[arg(long)]
        revision: Option<String>,
        /// Inspect the file closure and digest without writing a package.
        #[arg(long)]
        dry_run: bool,
    },
    /// Inspect database, active package and audit readiness without applying changes.
    Doctor(OperatorArgs),
    /// Read and explain the candidate activation plan without changing the database.
    Plan(OperatorArgs),
    /// Read the active package identity and database activation ledger.
    Status(OperatorArgs),
    /// Apply the reviewed package and fresh-schema activation with the migration credential.
    Apply {
        /// Runtime configuration file
        #[arg(long, value_name = "FILE")]
        runtime_config: PathBuf,
        /// Declared posture: development or production. Unset means production.
        #[arg(long = "posture", value_name = "POSTURE")]
        posture: Option<String>,
        /// Change or approval record identifier, such as OPS-1042 (1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit). Recorded only as an activation-scoped keyed hash.
        #[arg(long, value_name = "REFERENCE", value_parser = parse_operator_reference)]
        operator_reference: Option<String>,
        /// Backup reference recorded with activation; repeat for additional references.
        #[arg(long)]
        backup_reference: Vec<String>,
        /// How many items of open work this package may block. Take it from `plan`. Apply is refused, and changes nothing, when it finds more.
        #[arg(long, value_name = "COUNT", default_value_t = 0)]
        accept_blocked: u64,
    },
    /// End a review the active package blocks.
    ReviewRecovery {
        #[command(subcommand)]
        command: ReviewRecoveryCommand,
    },
    /// Create the migration and runtime roles and the database named by the runtime file.
    Provision(registry_platform_provision::ProvisionArgs),
    /// Call the Casework HTTP API with a saved connection or an explicit URL.
    Api {
        /// Declared posture: development or production. Unset means production.
        #[arg(long, value_name = "POSTURE")]
        posture: Option<String>,
        #[command(flatten)]
        args: Box<registry_cli_api::ApiArgs>,
    },
    /// Manage saved Casework API connections.
    Connection {
        /// Declared posture: development or production. Unset means production.
        #[arg(long, global = true, value_name = "POSTURE")]
        posture: Option<String>,
        #[command(subcommand)]
        command: registry_cli_api::ConnectionCommand,
    },
    #[command(name = "rstack-dev", hide = true)]
    RstackDev(registry_rstack_dev::Args),
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Runtime configuration file passed unchanged to the Casework runtime.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,
    /// Declared posture: development or production. Unset means production.
    #[arg(long = "posture", value_name = "POSTURE")]
    posture: Option<String>,

    /// Casework runtime executable for an unmanaged installation.
    #[arg(long, hide = true, env = "CASEWORK_BIN", value_name = "BINARY")]
    casework_bin: Option<PathBuf>,
}
#[derive(Debug, Subcommand)]
enum ReviewRecoveryCommand {
    /// Cancel one blocked review, so its producer can read `cancelled`.
    ///
    /// Use the migration role, the posture and package that are active, and a
    /// writable audit journal. The review must be open and blocked. A review
    /// that can continue is refused and nothing changes, also when it looks
    /// blocked only because this runtime configuration has no
    /// `contextProviders` entry for its provider. An operator cannot give a
    /// review any other outcome.
    ///
    /// A producer the package no longer has under the same issuer and subject
    /// cannot read the result. Put the old identity back until it has read it,
    /// or the applicant files again there.
    ///
    /// The audit journal records the operator reference given here as a keyed
    /// hash. It does not verify who ran the command.
    CancelReview {
        /// Runtime configuration file
        #[arg(long, value_name = "FILE")]
        runtime_config: PathBuf,
        /// Declared posture: development or production. Unset means production.
        #[arg(long = "posture", value_name = "POSTURE")]
        posture: Option<String>,
        /// Exact review request UUID, as `plan` lists it.
        #[arg(long, value_name = "UUID")]
        request_id: uuid::Uuid,
        /// Change or ticket record identifier, such as OPS-1042 (1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit). Recorded only as a keyed hash.
        #[arg(long, value_name = "REFERENCE", value_parser = parse_operator_reference)]
        operator_reference: String,
    },
}
#[derive(Debug, Subcommand)]
enum GenerateCommand {
    /// Write the identity facts Casework expects of its token issuer: OIDC settings, task authority and exchange bindings.
    IdentityFacts {
        /// Existing authored Casework project directory.
        #[arg(value_name = "PROJECT")]
        project: PathBuf,
        /// Runtime configuration file; no secret in it is resolved.
        #[arg(long, value_name = "FILE")]
        runtime_config: PathBuf,
        /// Declared posture: development or production. Unset means production.
        #[arg(long = "posture", value_name = "POSTURE")]
        posture: Option<String>,
        /// Issuer id under authentication.oidc.issuers to describe; required when several entries are configured.
        #[arg(long, value_name = "ID")]
        issuer: Option<String>,
        /// New file for the facts; an existing file is never overwritten.
        #[arg(long, value_name = "FILE")]
        output: PathBuf,
    },
}
#[derive(Debug, Subcommand)]
enum ProviderCommand {
    /// Create an approval project from a Base Registry Engine (BReg) Action and print missing configuration.
    Add {
        /// Declared posture: development or production. Unset means production. Generation requires development.
        #[arg(long, value_name = "POSTURE")]
        posture: Option<String>,
        /// New Casework directory, or a previously generated project to check without rewriting.
        #[arg(value_name = "DIRECTORY")]
        project: PathBuf,
        /// Authored BReg project inspected through its matching bregctl executable.
        #[arg(long, value_name = "PROJECT")]
        breg_project: PathBuf,
        /// Proposal-mode BReg Action to review.
        #[arg(long)]
        action: String,
        /// Approval stages and outcomes shared with caseworkctl init.
        #[arg(long, value_parser = templates::PATTERN_NAMES)]
        pattern: String,
        /// BReg deployment package to pair and compare before packaging Casework.
        #[arg(long, value_name = "DIRECTORY")]
        breg_package: Option<PathBuf>,
        /// Package directory written with a new project; omit to inspect the package without writing it.
        #[arg(long, value_name = "DIRECTORY", requires = "breg_package")]
        package_output: Option<PathBuf>,
        /// Matching bregctl executable used for public project and package inspection; otherwise use the rstack-selected helper or bregctl on PATH.
        #[arg(long, value_name = "BINARY")]
        bregctl_bin: Option<PathBuf>,
        #[command(flatten)]
        deadline: deadline::DeadlineArgs,
    },
    /// Verify native context and reader authority, then optionally retain its provider export.
    Pair {
        /// Declared posture: development or production. Unset means production.
        #[arg(long, value_name = "POSTURE")]
        posture: Option<String>,
        /// Existing Casework project with the exact vendored schema and context pin.
        #[arg(value_name = "PROJECT")]
        project: PathBuf,
        /// Declared Casework context provider to pair.
        #[arg(long)]
        provider_id: String,
        /// Native Base Registry Engine (BReg) deployment package containing the action's context export.
        #[arg(long, value_name = "DIRECTORY")]
        breg_package: PathBuf,
        /// Base Registry Engine (BReg) action that declares the required review context.
        #[arg(long)]
        action_id: String,
        /// Matching bregctl executable used to verify the producer package; otherwise use the rstack-selected helper or bregctl on PATH.
        #[arg(long, value_name = "BINARY")]
        bregctl_bin: Option<PathBuf>,
        /// Write the verified provider export and description reference after validation.
        #[arg(long)]
        apply: bool,
    },
    /// Show what reviewers gain and lose after a Base Registry Engine (BReg) Action changed its review context, then optionally copy the change.
    Refresh {
        /// Declared posture: development or production. Unset means production.
        #[arg(long, value_name = "POSTURE")]
        posture: Option<String>,
        /// Existing Casework project whose context pins, display schema and retained export may change.
        #[arg(value_name = "PROJECT")]
        project: PathBuf,
        /// Declared Casework context provider to refresh.
        #[arg(long)]
        provider_id: String,
        /// Authored BReg project that holds the changed Action; it is only read.
        #[arg(long, value_name = "PROJECT")]
        breg_project: PathBuf,
        /// BReg Action that this provider already serves.
        #[arg(long)]
        action_id: String,
        /// Matching bregctl executable used to read the BReg project; otherwise use the rstack-selected helper or bregctl on PATH.
        #[arg(long, value_name = "BINARY")]
        bregctl_bin: Option<PathBuf>,
        /// Write the changed pins, display schema and retained export. Stages, outcomes, queues, producers and people are never changed.
        #[arg(long)]
        apply: bool,
    },
}
#[derive(Debug, Args)]
struct ProjectArgs {
    /// Declared posture: development or production. Unset means production.
    #[arg(long, value_name = "POSTURE")]
    posture: Option<String>,
    /// Existing authored Casework project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,
}
#[derive(Debug, Args)]
struct TestArgs {
    /// Declared posture: development or production. Unset means production.
    #[arg(long, value_name = "POSTURE")]
    posture: Option<String>,
    /// Existing authored Casework project and its offline fixtures.
    project: PathBuf,
    /// Refuse authored warnings as well as errors.
    /// Development posture listings do not count.
    #[arg(long)]
    deny_warnings: bool,
}
#[derive(Debug, Args)]
struct OperatorArgs {
    /// Runtime configuration file
    #[arg(long, value_name = "FILE")]
    runtime_config: PathBuf,
    /// Declared posture: development or production. Unset means production.
    #[arg(long = "posture", value_name = "POSTURE")]
    posture: Option<String>,
}
#[derive(Debug, Args)]
struct CheckArgs {
    /// Existing authored Casework project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,
    /// Compatibility shorthand for production posture and package closure.
    #[arg(long, hide = true)]
    production: bool,
    /// Require exact package input closure. Requires production posture.
    #[arg(long)]
    require_package_closure: bool,
    /// Refuse authored warnings as well as errors.
    /// Development posture listings do not count.
    #[arg(long)]
    deny_warnings: bool,
    /// Compare imported provider contracts with this native Base Registry Engine (BReg) deployment package.
    #[arg(long, value_name = "DIRECTORY")]
    against_breg_package: Option<PathBuf>,
    /// Limit native package comparison to this declared provider.
    #[arg(long, requires = "against_breg_package")]
    provider_id: Option<String>,
    /// Matching bregctl executable used for native package verification; otherwise use the rstack-selected helper or bregctl on PATH.
    #[arg(long, value_name = "BINARY")]
    bregctl_bin: Option<PathBuf>,
    /// Runtime configuration file
    #[arg(long, value_name = "FILE")]
    runtime_config: Option<PathBuf>,
    /// Declared posture: development or production. Unset means production.
    #[arg(long = "posture", value_name = "POSTURE")]
    posture: Option<String>,
    /// Resolve configured environment substitutions while checking the runtime file.
    #[arg(long, requires = "runtime_config")]
    environment: bool,
    /// Internal local review preflight, before BReg activation supplies the export.
    #[arg(long, hide = true, conflicts_with_all = ["runtime_config", "against_breg_package", "production", "require_package_closure", "deny_warnings"])]
    review_package_provider: Option<String>,
}
fn parse_operator_reference(value: &str) -> Result<String, String> {
    registry_casework::validate_operator_reference(value)?;
    Ok(value.to_owned())
}

pub fn command() -> clap::Command {
    Cli::command()
}
pub fn main_entry() -> ExitCode {
    registry_cli_report::install_panic_hook(
        registry_cli_report::Identity {
            binary: "caseworkctl",
            api_version: report::REPORT_API_VERSION,
            kind: report::REPORT_KIND,
            version: registry_platform_buildinfo::DISPLAY_VERSION,
        },
        registry_cli_report::json_requested(std::env::args_os()),
    );
    main_entry_from(std::env::args_os(), &mut io::stdout(), &mut io::stderr())
}
pub fn main_entry_from(
    args: impl IntoIterator<Item = OsString>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> ExitCode {
    main_entry_with_posture_resolver(args, stdout, stderr, declared)
}

fn main_entry_with_posture_resolver(
    args: impl IntoIterator<Item = OsString>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    resolve: impl FnOnce(
        Option<&str>,
    ) -> Result<DeclaredPosture, registry_platform_config::PostureError>,
) -> ExitCode {
    let args: Vec<_> = args.into_iter().collect();
    let format_supplied = args
        .iter()
        .skip(1)
        .take_while(|arg| arg.as_os_str() != "--")
        .any(|arg| {
            arg.as_os_str() == "--format"
                || arg
                    .to_str()
                    .is_some_and(|value| value.starts_with("--format="))
        });
    let json_output = args.iter().enumerate().any(|(index, arg)| {
        arg == "--format=json"
            || (arg == "--format" && args.get(index + 1).is_some_and(|value| value == "json"))
    });
    let parsed = Cli::command()
        .try_get_matches_from(args)
        .and_then(|matches| Cli::from_arg_matches(&matches).map(|cli| (cli, matches)));
    let (cli, matches) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            if !error.use_stderr() {
                return if write!(stdout, "{error}").is_ok() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(OPERATIONAL_FAILURE_EXIT)
                };
            }
            let diagnostic = registry_platform_yaml::Diagnostic::error(
                "casework.usage.invalid",
                "",
                report::usage_message(&error),
                "Run caseworkctl --help for supported commands and arguments.",
            );
            if json_output {
                let written = report::CliReport::failure(
                    "usage",
                    report::ReportStatus::UsageError,
                    vec![diagnostic],
                )
                .and_then(|value| serde_json::to_value(value).map_err(Into::into))
                .and_then(|value| report::write(&value, stdout).map_err(Into::into));
                if written.is_err() {
                    return ExitCode::from(OPERATIONAL_FAILURE_EXIT);
                }
            } else {
                if writeln!(stderr, "{}", diagnostic.message).is_err() {
                    return ExitCode::from(OPERATIONAL_FAILURE_EXIT);
                }
            }
            return ExitCode::from(report::USAGE_EXIT);
        }
    };
    let Cli { format, command } = cli;
    if matches!(format, OutputFormat::Junit) && !matches!(command, Command::Test(_)) {
        return junit::unsupported(&matches, stderr);
    }
    let command_posture = match command.posture_flag() {
        Some(Err(diagnostic)) => return posture_usage(diagnostic, format, stdout, stderr),
        Some(Ok(flag)) => match resolve(flag) {
            Ok(value) => {
                if matches!(&command, Command::Check(args) if args.require_package_closure)
                    && value.posture != Posture::Production
                {
                    return posture_usage(
                        registry_platform_yaml::Diagnostic::error(
                            "platform.posture.conflict",
                            "posture",
                            "--require-package-closure requires production posture",
                            "Declare production posture or omit --require-package-closure.",
                        ),
                        format,
                        stdout,
                        stderr,
                    );
                }
                Some(value)
            }
            Err(error) => {
                return posture_usage(
                    registry_platform_yaml::Diagnostic::error(
                        error.code(),
                        "posture",
                        error.message(),
                        error.suggested_action(),
                    ),
                    format,
                    stdout,
                    stderr,
                )
            }
        },
        None => None,
    };
    let command = match command {
        Command::Serve(args) => {
            return serve(
                args,
                format,
                format_supplied,
                stdout,
                stderr,
                command_posture.expect("serve declares posture"),
            )
        }
        Command::Provision(args) => {
            return provision::run(
                args,
                matches!(format, OutputFormat::Json),
                command_posture.expect("provision declares posture"),
            );
        }
        Command::Api { args, .. } => return api(*args, format_supplied, stderr),
        Command::Connection { command, .. } => {
            return connection(command, format, format_supplied, stderr);
        }
        Command::RstackDev(args) => return registry_rstack_dev::run(args, stdout, stderr),
        command => command,
    };
    let kind = command_kind(&command);
    let report_command = command.report_command();
    let explicit_bregctl_check =
        matches!(&command, Command::Check(args) if args.bregctl_bin.is_some());
    if report_command == "internal" {
        return match run(command, command_posture) {
            Ok(_) => ExitCode::SUCCESS,
            Err(error) => {
                let (exit, diagnostic) = classify_failure(kind, &error);
                let value = json!({
                    "ok":false,"command":"internal","status":report::failure_status(exit),
                    "apiVersion":report::REPORT_API_VERSION,"kind":report::REPORT_KIND,
                    "diagnostics":[diagnostic]
                });
                let written = match format {
                    OutputFormat::Json => report::write(&value, stdout),
                    OutputFormat::Human | OutputFormat::Junit => render_human(&value, stderr),
                };
                ExitCode::from(if written.is_ok() {
                    exit
                } else {
                    OPERATIONAL_FAILURE_EXIT
                })
            }
        };
    }
    let (result, junit_run) = match (format, command) {
        (OutputFormat::Junit, Command::Test(args)) => {
            let mut fixtures = Vec::new();
            let result =
                project::test_with_fixtures(&args.project, args.deny_warnings, &mut fixtures);
            (result, Some((args, fixtures)))
        }
        (_, command) => (run(command, command_posture), None),
    };
    let result = result.and_then(|value| report::CliReport::from_value(report_command, value));
    let (value, exit) = match result {
        Ok(value) => {
            let value =
                serde_json::to_value(value).expect("a typed Casework command report serializes");
            let failed = value["ok"] != true;
            (value, if failed { DOMAIN_REFUSAL_EXIT } else { 0 })
        }
        Err(error) => {
            let (exit, mut diagnostic) = classify_failure(kind, &error);
            if let Some(launch) = error
                .downcast_ref::<provider_pair::BregctlLaunch>()
                .filter(|_| explicit_bregctl_check)
            {
                let helper = BREGCTL;
                diagnostic["path"] = json!(helper.explicit_source);
                diagnostic["message"] = json!(format!(
                    "Could not start {} at {} selected by {}.",
                    helper.binary,
                    launch.path.display(),
                    helper.explicit_source,
                ));
                diagnostic["suggestedAction"] = json!(
                    "Select an executable from the same Registry Stack release with --bregctl-bin, or omit --bregctl-bin when invoking caseworkctl through managed rstack to use the matching helper."
                );
            }
            let (exit, diagnostics) = if let Some(activation) = activation_failure(&error) {
                activation
            } else {
                (
                    exit,
                    error
                        .chain()
                        .find_map(|cause| {
                            cause.downcast_ref::<registry_casework::RuntimeConfigError>()
                        })
                        .and_then(registry_casework::RuntimeConfigError::load_diagnostics)
                        .map(<[_]>::to_vec)
                        .or_else(|| {
                            configuration_report(&error).map(|report| report.diagnostics().to_vec())
                        })
                        .unwrap_or_else(|| {
                            vec![registry_platform_yaml::Diagnostic::error(
                                diagnostic["code"].as_str().unwrap_or("caseworkctl.refused"),
                                diagnostic["path"].as_str().unwrap_or(""),
                                diagnostic["message"]
                                    .as_str()
                                    .unwrap_or("operation refused"),
                                diagnostic["suggestedAction"]
                                    .as_str()
                                    .unwrap_or("Correct the named input and retry."),
                            )]
                        }),
                )
            };
            let status = if exit == OPERATIONAL_FAILURE_EXIT {
                report::ReportStatus::OperationalFailure
            } else {
                report::ReportStatus::DomainRefusal
            };
            let value = report::CliReport::failure(report_command, status, diagnostics)
                .and_then(|value| serde_json::to_value(value).map_err(Into::into))
                .expect("a declared Casework command accepts its failure report");
            (value, exit)
        }
    };
    let written = if let Some((args, fixtures)) = junit_run {
        junit::write(&args, &fixtures, &value, stdout, stderr)
    } else if matches!(format, OutputFormat::Json) {
        // The lifecycle describes the review contract and has a closed report shape.
        let report_posture = command_posture.filter(|_| report_command != "lifecycle");
        report::write_with_posture(&value, stdout, report_posture)
    } else if exit != 0 {
        render_human(&value, stderr)
    } else {
        render_human(&value, stdout)
    };
    ExitCode::from(if written.is_ok() {
        exit
    } else {
        OPERATIONAL_FAILURE_EXIT
    })
}

fn posture_usage(
    diagnostic: registry_platform_yaml::Diagnostic,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let value =
        report::CliReport::failure("usage", report::ReportStatus::UsageError, vec![diagnostic])
            .and_then(|value| serde_json::to_value(value).map_err(Into::into))
            .expect("a usage report serializes");
    let result = match format {
        OutputFormat::Json => report::write(&value, stdout),
        OutputFormat::Human | OutputFormat::Junit => render_human(&value, stderr),
    };
    ExitCode::from(if result.is_ok() {
        report::USAGE_EXIT
    } else {
        OPERATIONAL_FAILURE_EXIT
    })
}

const DOMAIN_REFUSAL_EXIT: u8 = 1;
use report::OPERATIONAL_FAILURE_EXIT;

#[derive(Debug)]
struct ChildReportOperationalFailure;

impl fmt::Display for ChildReportOperationalFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a required peer CLI command did not complete")
    }
}

impl std::error::Error for ChildReportOperationalFailure {}

fn child_report_failure(
    status: ExitStatus,
    domain_refusal: impl std::error::Error + Send + Sync + 'static,
) -> anyhow::Error {
    if status.code() == Some(i32::from(DOMAIN_REFUSAL_EXIT)) {
        anyhow::Error::new(domain_refusal)
    } else {
        anyhow::Error::new(ChildReportOperationalFailure)
    }
}

#[derive(Clone, Copy)]
enum CommandKind {
    Authoring,
    Operational,
}
fn command_kind(command: &Command) -> CommandKind {
    if matches!(
        command,
        Command::Doctor(_)
            | Command::Plan(_)
            | Command::Apply { .. }
            | Command::ReviewRecovery { .. }
            | Command::Status(_)
            | Command::Api { .. }
            | Command::Connection { .. }
    ) {
        CommandKind::Operational
    } else {
        CommandKind::Authoring
    }
}
fn classify_failure(kind: CommandKind, error: &anyhow::Error) -> (u8, Value) {
    if error
        .chain()
        .any(|cause| cause.is::<ChildReportOperationalFailure>())
    {
        return (
            OPERATIONAL_FAILURE_EXIT,
            json!({"severity":"error","code":"caseworkctl.peer-operational-failure","path":"runtime","message":"A required peer CLI command did not complete.","suggestedAction":"Restore the peer CLI or its runtime dependency, then retry."}),
        );
    }
    if let Some(failure) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<provider_add::ProviderAddFailure>())
    {
        let (code, path, message, action) = failure.diagnostic();
        return (
            DOMAIN_REFUSAL_EXIT,
            json!({"severity":"error","code":code,"path":path,"message":message,"suggestedAction":action}),
        );
    }
    if let Some(failure) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<provider_refresh::ProviderRefreshFailure>())
    {
        let (code, path, message, action) = failure.diagnostic();
        return (
            DOMAIN_REFUSAL_EXIT,
            json!({"severity":"error","code":code,"path":path,"message":message,"suggestedAction":action}),
        );
    }
    if let Some(failure) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<provider_pair::PairingFailure>())
    {
        let (code, path, message, action) = failure.diagnostic();
        return (
            DOMAIN_REFUSAL_EXIT,
            json!({"severity":"error","code":code,"artifact":"provider-pair","path":path,"message":message,"suggestedAction":action}),
        );
    }
    if let Some(registry_casework::StoreError::DatabaseTransport(transport)) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<registry_casework::StoreError>())
    {
        return (
            DOMAIN_REFUSAL_EXIT,
            json!({
                "severity": "error",
                "code": transport.code(),
                "path": format!("runtime.yaml:{}", transport.database_pointer()),
                "message": transport.to_string(),
                "suggestedAction": transport.suggested_action(),
            }),
        );
    }
    if let Some(runtime) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<registry_casework::RuntimeConfigError>())
    {
        let unavailable = matches!(runtime, registry_casework::RuntimeConfigError::Oidc)
            || error.chain().any(|cause| cause.is::<std::io::Error>());
        return (
            if unavailable {
                OPERATIONAL_FAILURE_EXIT
            } else {
                DOMAIN_REFUSAL_EXIT
            },
            json!({"severity":"error","code":runtime.code(),"path":format!("runtime.yaml:{}",runtime.pointer()),"message":if unavailable{"The configured runtime dependency is unavailable."}else{"The runtime configuration was refused."},"suggestedAction":runtime.suggested_action()}),
        );
    }
    if let Some(refusal) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<project::ProjectRefusal>())
    {
        return match refusal {
            project::ProjectRefusal::IssuerRequired(_) => (
                DOMAIN_REFUSAL_EXIT,
                json!({
                    "severity": "error",
                    "code": identity::ISSUER_REQUIRED_CODE,
                    "path": "runtime.yaml:/authentication/oidc/issuers",
                    "message": refusal.to_string(),
                    "suggestedAction": "Pass --issuer with the id of the issuer entry under authentication.oidc.issuers to describe.",
                }),
            ),
            project::ProjectRefusal::UnknownIssuer => (
                DOMAIN_REFUSAL_EXIT,
                json!({
                    "severity": "error",
                    "code": identity::UNKNOWN_ISSUER_CODE,
                    "path": "runtime.yaml:/authentication/oidc/issuers",
                    "message": refusal.to_string(),
                    "suggestedAction": "Pass --issuer with one of the issuer ids declared under authentication.oidc.issuers.",
                }),
            ),
            project::ProjectRefusal::DestinationExists(_) => (
                DOMAIN_REFUSAL_EXIT,
                json!({
                    "severity": "error",
                    "code": "caseworkctl.refused",
                    "path": "runtime",
                    "message": refusal.to_string(),
                    "suggestedAction": "Give a directory that does not exist yet.",
                }),
            ),
            _ => (
                DOMAIN_REFUSAL_EXIT,
                json!({"severity":"error","code":"caseworkctl.refused","path":"runtime","message":"The authored input was refused.","suggestedAction":"Correct the named input or runtime dependency, then retry."}),
            ),
        };
    }
    let io_failure = error.chain().any(|cause| cause.is::<std::io::Error>());
    let domain = !io_failure && configuration_report(error).is_some();
    let internal = !io_failure && !domain && matches!(kind, CommandKind::Authoring);
    (
        if domain {
            DOMAIN_REFUSAL_EXIT
        } else {
            OPERATIONAL_FAILURE_EXIT
        },
        json!({"severity":"error","code":if io_failure{"caseworkctl.io-failure"}else if domain{"caseworkctl.refused"}else if internal{"caseworkctl.internal-error"}else{"caseworkctl.operational-failure"},"path":if io_failure{"filesystem"}else{"runtime"},"message":if io_failure{"A required filesystem operation failed."}else if domain{"The authored input was refused."}else if internal{"The command stopped because of an internal error."}else{"A Casework runtime dependency check failed."},"suggestedAction":if io_failure{"Correct the path or permissions, then retry."}else if internal{"Preserve the input, check for a corrected release, and report the diagnostic code."}else{"Correct the named input or runtime dependency, then retry."}}),
    )
}

fn activation_failure(
    error: &anyhow::Error,
) -> Option<(u8, Vec<registry_platform_yaml::Diagnostic>)> {
    use registry_casework::{ActivationError, StoreError};
    use registry_platform_yaml::Diagnostic;
    if let Some(cancel) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<registry_casework::CancelBlockedReviewError>())
    {
        return cancel_failure(cancel);
    }
    if let Some(activation) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ActivationError>())
    {
        let classified = match activation {
            ActivationError::Refused(refusals)=>Some((DOMAIN_REFUSAL_EXIT,refusals.iter().map(|refusal|report::operator_refusal_diagnostic(&refusal.code,&refusal.path,&refusal.message)).collect())),
            ActivationError::OpenWorkBlocked{open_work,..}=>Some((DOMAIN_REFUSAL_EXIT,std::iter::once(Diagnostic::error("casework.activation.open-work-blocked","effects.openWork",activation.to_string(),format!("Run caseworkctl plan --runtime-config FILE to see what is blocked and how to resolve it. To block it and apply, run {}",error.downcast_ref::<project::ApplyCommand>().map_or("caseworkctl apply with --accept-blocked",|command|&command.0)))).chain(project::blocked_work_warnings(open_work)).collect())),
            ActivationError::Store(StoreError::AuditUnavailable)=>Some((OPERATIONAL_FAILURE_EXIT,vec![Diagnostic::error("casework.activation.audit-unavailable","runtime.yaml:/audit","The audit destination refused the activation request; the package was not applied.","Restore the audit destination, then apply again.")])),
            ActivationError::AppliedUnaudited{..}=>Some((OPERATIONAL_FAILURE_EXIT,vec![Diagnostic::error("casework.activation.applied-unaudited","runtime.yaml:/audit",activation.to_string(),"The package is active. Restore audit and confirm the activation with caseworkctl status --runtime-config FILE before taking another action.")])),
            ActivationError::Store(_)=>None,
        };
        if classified.is_some() {
            return classified;
        }
    }
    if error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<StoreError>(),
            Some(StoreError::LedgerUnreadable { .. })
        ) || matches!(
            cause.downcast_ref::<ActivationError>(),
            Some(ActivationError::Store(StoreError::LedgerUnreadable { .. }))
        )
    }) {
        return Some((DOMAIN_REFUSAL_EXIT,vec![Diagnostic::error("casework.activation.ledger-unreadable","runtime.yaml:/database/runtimeUrlRef","The runtime role cannot read the activation ledger.","Run caseworkctl apply --runtime-config FILE using the migration credential to restore runtime grants, then plan again.")]));
    }
    None
}

fn cancel_failure(
    error: &registry_casework::CancelBlockedReviewError,
) -> Option<(u8, Vec<registry_platform_yaml::Diagnostic>)> {
    use registry_casework::{CancelBlockedReviewError as Cancel, ReviewRuntimeError, StoreError};
    let (exit, code, path, action) = match error {
        Cancel::OperatorReference => (
            DOMAIN_REFUSAL_EXIT,
            "operator-reference-invalid",
            "--operator-reference",
            "Pass the change or ticket record that approves the cancel.",
        ),
        Cancel::NotActive(_) => (
            DOMAIN_REFUSAL_EXIT,
            "package-not-active",
            "runtime.yaml:/package",
            "Use the runtime configuration and posture that are serving, then cancel again.",
        ),
        Cancel::NotFound => (
            DOMAIN_REFUSAL_EXIT,
            "review-not-found",
            "--request-id",
            "Take the request id from caseworkctl plan or caseworkctl doctor.",
        ),
        Cancel::Settled => (
            DOMAIN_REFUSAL_EXIT,
            "review-settled",
            "--request-id",
            "Nothing is left to do. The producer reads the recorded result.",
        ),
        Cancel::NotBlocked => (
            DOMAIN_REFUSAL_EXIT,
            "review-not-blocked",
            "--request-id",
            "Leave the review to its reviewers, or ask its producer to cancel it.",
        ),
        Cancel::Review(ReviewRuntimeError::Store(StoreError::AuditUnavailable)) => (
            OPERATIONAL_FAILURE_EXIT,
            "audit-unavailable",
            "runtime.yaml:/audit",
            "Restore the audit destination, then run the command again. It reports review-settled if the review was already cancelled.",
        ),
        Cancel::Review(_) => return None,
    };
    Some((
        exit,
        vec![registry_platform_yaml::Diagnostic::error(
            format!("casework.review-recovery.{code}"),
            path,
            error.to_string(),
            action,
        )],
    ))
}
#[cfg(test)]
mod operator_tests;
#[cfg(test)]
mod posture_dispatch_tests;

impl Command {
    fn posture_flag(&self) -> Option<Result<Option<&str>, registry_platform_yaml::Diagnostic>> {
        let flag = match self {
            Self::Serve(args) => args.posture.as_deref(),
            Self::Provision(args) => args.posture.as_deref(),
            Self::Apply { posture, .. }
            | Self::Init { posture, .. }
            | Self::Types { posture, .. }
            | Self::Package { posture, .. }
            | Self::Lifecycle { posture }
            | Self::Api { posture, .. }
            | Self::Connection { posture, .. }
            | Self::Provider {
                command:
                    ProviderCommand::Add { posture, .. }
                    | ProviderCommand::Pair { posture, .. }
                    | ProviderCommand::Refresh { posture, .. },
            }
            | Self::ReviewRecovery {
                command: ReviewRecoveryCommand::CancelReview { posture, .. },
            }
            | Self::Generate {
                command: GenerateCommand::IdentityFacts { posture, .. },
            } => posture.as_deref(),
            Self::Doctor(args) | Self::Plan(args) | Self::Status(args) => args.posture.as_deref(),
            Self::Explain(args) => args.posture.as_deref(),
            Self::Test(args) => args.posture.as_deref(),
            Self::Check(args) if args.production => {
                if args.posture.as_deref() == Some("development") {
                    return Some(Err(registry_platform_yaml::Diagnostic::error(
                        "platform.posture.conflict",
                        "posture",
                        "--production and --posture development contradict each other",
                        "Use one of them.",
                    )));
                }
                args.posture.as_deref().or(Some("production"))
            }
            Self::Check(args) => args.posture.as_deref(),
            _ => return None,
        };
        Some(Ok(flag))
    }

    fn report_command(&self) -> &'static str {
        match self {
            Self::Init { .. } => "init",
            Self::Serve(_) => "serve",
            Self::Check(_) => "check",
            Self::Explain(_) => "explain",
            Self::Test(_) => "test",
            Self::Types { .. } => "types",
            Self::Generate { command } => match command {
                GenerateCommand::IdentityFacts { .. } => "generate-identity-facts",
            },
            Self::Provider { command } => match command {
                ProviderCommand::Add { .. } => "provider-add",
                ProviderCommand::Pair { .. } => "provider-pair",
                ProviderCommand::Refresh { .. } => "provider-refresh",
            },
            Self::Lifecycle { .. } => "lifecycle",
            Self::Package { .. } => "package",
            Self::Doctor(_) => "doctor",
            Self::Plan(_) => "plan",
            Self::Status(_) => "status",
            Self::Apply { .. } => "apply",
            Self::ReviewRecovery { command } => match command {
                ReviewRecoveryCommand::CancelReview { .. } => "review-recovery-cancel-review",
            },
            Self::Provision(_) => "provision",
            Self::Api { .. } => "api",
            Self::Connection { .. } => "connection",
            Self::RstackDev(_) => "rstack-dev",
        }
    }
}

fn run(command: Command, posture: Option<DeclaredPosture>) -> Result<Value> {
    let posture = || posture.expect("runtime commands declare posture");
    match command {
        Command::Serve(_) => unreachable!("serve replaces the ctl process before report dispatch"),
        Command::Init {
            project,
            template,
            deadline,
            ..
        } => project::init_with_deadline(&project, &template, deadline.deadline().as_ref()),
        Command::Check(args) => {
            if let Some(provider) = args.review_package_provider.as_deref() {
                return project::check_review_package(&args.project, provider);
            }
            let require_package_closure = args.require_package_closure || args.production;
            let (mut report, sessions) = if let Some(runtime) = args.runtime_config {
                project::check_runtime_config(
                    &args.project,
                    &runtime,
                    args.environment,
                    args.deny_warnings,
                    project::check_authored(&args.project, require_package_closure),
                    posture(),
                )?
            } else {
                (
                    project::check_with_acceptances(
                        &args.project,
                        require_package_closure,
                        args.deny_warnings,
                    )?,
                    Default::default(),
                )
            };
            if let Some(package) = args.against_breg_package {
                let bregctl = bregctl_binary(args.bregctl_bin.as_deref())?;
                report["bregPackage"] = provider_pair::compare(
                    &args.project,
                    &package,
                    args.provider_id.as_deref(),
                    &bregctl,
                    &sessions,
                )?;
            }
            Ok(report)
        }
        Command::Explain(args) => project::explain(&args.project),
        Command::Test(args) => project::test(&args.project, args.deny_warnings),
        Command::Types {
            project, output, ..
        } => project_types::generate(&project, &output),
        Command::Generate {
            command:
                GenerateCommand::IdentityFacts {
                    project,
                    runtime_config,
                    issuer,
                    output,
                    ..
                },
        } => identity::generate(
            &project,
            &runtime_config,
            &output,
            issuer.as_deref(),
            posture(),
        ),
        Command::Provider {
            command:
                ProviderCommand::Add {
                    posture: _,
                    project,
                    breg_project,
                    action,
                    pattern,
                    breg_package,
                    package_output,
                    bregctl_bin,
                    deadline,
                },
        } => {
            let bregctl = bregctl_binary(bregctl_bin.as_deref())?;
            provider_add::add(
                &project,
                &breg_project,
                &action,
                &pattern,
                breg_package.as_deref(),
                package_output.as_deref(),
                &bregctl,
                deadline.deadline().as_ref(),
                posture(),
            )
        }
        Command::Provider {
            command:
                ProviderCommand::Pair {
                    project,
                    provider_id,
                    breg_package,
                    action_id,
                    bregctl_bin,
                    apply,
                    ..
                },
        } => {
            let bregctl = bregctl_binary(bregctl_bin.as_deref())?;
            provider_pair::pair(
                &project,
                &provider_id,
                &breg_package,
                &action_id,
                &bregctl,
                apply,
            )
        }
        Command::Provider {
            command:
                ProviderCommand::Refresh {
                    project,
                    provider_id,
                    breg_project,
                    action_id,
                    bregctl_bin,
                    apply,
                    ..
                },
        } => {
            let bregctl = bregctl_binary(bregctl_bin.as_deref())?;
            provider_refresh::refresh(
                &project,
                &provider_id,
                &breg_project,
                &action_id,
                &bregctl,
                apply,
            )
        }
        Command::Lifecycle { .. } => Ok(
            json!({"ok":true,"command":"lifecycle","lifecycles":[registry_casework_core::review_lifecycle()]}),
        ),
        Command::Package {
            project,
            output,
            revision,
            dry_run,
            ..
        } => {
            if dry_run {
                project::package_dry_run(&project, revision.as_deref())
            } else {
                project::package(
                    &project,
                    &output.ok_or_else(|| anyhow::anyhow!("--output is required"))?,
                    revision.as_deref(),
                )
            }
        }
        Command::Doctor(args) => project::doctor(&args.runtime_config, posture()),
        Command::Plan(args) => project::plan(&args.runtime_config, posture()),
        Command::Status(args) => project::status(&args.runtime_config, posture()),
        Command::Apply {
            runtime_config,
            operator_reference,
            backup_reference,
            accept_blocked,
            ..
        } => project::apply(
            &runtime_config,
            registry_casework::ApplyRequest {
                operator_reference,
                backup_references: backup_reference,
                accept_blocked,
            },
            posture(),
        ),
        Command::ReviewRecovery {
            command:
                ReviewRecoveryCommand::CancelReview {
                    runtime_config,
                    request_id,
                    operator_reference,
                    ..
                },
        } => project::cancel_review(&runtime_config, request_id, &operator_reference, posture()),
        Command::Provision(_) => unreachable!("provision writes its own report"),
        Command::Api { .. } | Command::Connection { .. } => {
            unreachable!("raw API commands bypass report dispatch")
        }
        Command::RstackDev(_) => unreachable!("the rstack dev runner bypasses report dispatch"),
    }
}

fn api(args: registry_cli_api::ApiArgs, format_supplied: bool, stderr: &mut dyn Write) -> ExitCode {
    if format_supplied {
        let _ = writeln!(
            stderr,
            "error: --format is not supported by api because the HTTP response is written to stdout unchanged"
        );
        return ExitCode::from(report::USAGE_EXIT);
    }
    match registry_cli_api::run_api_with_profile_query_param("casework", args, "accessProfile") {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(stderr, "error: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}

fn connection(
    command: registry_cli_api::ConnectionCommand,
    format: OutputFormat,
    format_supplied: bool,
    stderr: &mut dyn Write,
) -> ExitCode {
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
    if format_supplied {
        let _ = writeln!(
            stderr,
            "error: --format is not supported by connection; remove it and retry"
        );
        return ExitCode::from(report::USAGE_EXIT);
    }
    match registry_cli_api::run_connection("casework", command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(stderr, "error: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}

const BREGCTL: HelperSpec = HelperSpec {
    cli: "caseworkctl",
    binary: "bregctl",
    component: "breg",
    explicit_source: "--bregctl-bin",
    managed_env: "RSTACK_BREGCTL_BIN",
};

const CASEWORK: HelperSpec = HelperSpec {
    cli: "caseworkctl",
    binary: "casework",
    component: "casework",
    explicit_source: "--casework-bin or CASEWORK_BIN",
    managed_env: "RSTACK_CASEWORK_BIN",
};

fn serve(
    args: ServeArgs,
    format: OutputFormat,
    format_supplied: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    declared: DeclaredPosture,
) -> ExitCode {
    if format_supplied {
        let diagnostic = registry_platform_yaml::Diagnostic::error(
            "casework.usage.invalid",
            "format",
            "--format does not apply to the serve command because service logs keep the Casework runtime contract.",
            "Remove --format and retry the serve command.",
        );
        let result: Result<()> = match format {
            OutputFormat::Human | OutputFormat::Junit => {
                writeln!(stderr, "{}", diagnostic.message).map_err(Into::into)
            }
            OutputFormat::Json => report::CliReport::failure(
                "usage",
                report::ReportStatus::UsageError,
                vec![diagnostic],
            )
            .and_then(|report| serde_json::to_value(report).map_err(Into::into))
            .and_then(|value| report::write(&value, stdout).map_err(Into::into)),
        };
        if result.is_err() {
            let _ = writeln!(stderr, "caseworkctl: output could not be written");
            return ExitCode::from(OPERATIONAL_FAILURE_EXIT);
        }
        return ExitCode::from(report::USAGE_EXIT);
    }

    let binary = match resolve_managed(CASEWORK, args.casework_bin.as_deref()) {
        Ok(Some(binary)) => binary,
        Ok(None) => args
            .casework_bin
            .unwrap_or_else(|| PathBuf::from("casework")),
        Err(error) => {
            let _ = writeln!(
                stderr,
                "caseworkctl serve could not select casework: {error:#}"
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
    replace_with_service(command, "casework", stderr)
}

#[cfg(unix)]
fn replace_with_service(
    mut command: ProcessCommand,
    name: &str,
    stderr: &mut dyn Write,
) -> ExitCode {
    use std::os::unix::process::CommandExt as _;

    let error = command.exec();
    let _ = writeln!(stderr, "caseworkctl serve could not start {name}: {error}");
    ExitCode::from(OPERATIONAL_FAILURE_EXIT)
}

#[cfg(not(unix))]
fn replace_with_service(
    mut command: ProcessCommand,
    name: &str,
    stderr: &mut dyn Write,
) -> ExitCode {
    match command.status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(OPERATIONAL_FAILURE_EXIT),
        ),
        Err(error) => {
            let _ = writeln!(stderr, "caseworkctl serve could not start {name}: {error}");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

fn bregctl_binary(explicit: Option<&std::path::Path>) -> Result<PathBuf> {
    Ok(resolve_managed(BREGCTL, explicit)?
        .or_else(|| explicit.map(std::path::Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("bregctl")))
}

fn render_human(value: &Value, out: &mut (impl Write + ?Sized)) -> io::Result<()> {
    let diagnostics: Vec<registry_platform_yaml::Diagnostic> =
        serde_json::from_value(value["diagnostics"].clone()).map_err(io::Error::other)?;
    if !diagnostics.is_empty() {
        let mut report = registry_platform_yaml::Report::new(diagnostics);
        if let Some(files) = value["filesChecked"]
            .as_u64()
            .and_then(|files| usize::try_from(files).ok())
        {
            report.set_files_checked(files);
        }
        write!(out, "{}", report.render_human())?;
        if value["ok"] == false && value["command"] != "provider-add" {
            return Ok(());
        }
    }
    if value["command"] == "provider-add" {
        // A flattened Option<ProviderAddData> has `outcome` exactly when its
        // complete typed payload is present. Bare failures render diagnostics only.
        return if value.get("outcome").is_some() {
            render_provider_add(value, out)
        } else {
            Ok(())
        };
    }
    writeln!(
        out,
        "{}",
        serde_json::to_string_pretty(value).map_err(io::Error::other)?
    )
}

/// What each file in a project that `provider add` creates is for.
const CREATED_FILES: &str = "\
- casework.yaml: the review policy, who decides at each stage, and the producer Casework trusts.
- schemas, context-providers: the review context this policy is bound to, copied from the BReg project.
- runtime.example.yaml: a template for the deployment's runtime file. Its paths, URLs and client IDs are placeholders.
- service.yaml, dev.yaml, dev-journeys.yaml: used only when rstack dev runs this review project alone.
When a Base Registry Engine (BReg) project's own service.yaml or dev.yaml lists this review project, that run does not read those last three files and you can delete them. In that run, give the person who submits reviews the subject that casework.yaml trusts under trustedProducers.
";

fn render_provider_add(data: &Value, out: &mut (impl Write + ?Sized)) -> io::Result<()> {
    for field in ["changes", "deployment"] {
        if let Some(changes) = data[field].as_array() {
            for change in changes {
                writeln!(
                    out,
                    "{}: {}",
                    change["path"].as_str().unwrap_or_default(),
                    change["explanation"].as_str().unwrap_or_default()
                )?;
                write_yaml(&change["yaml"], out)?;
            }
        }
    }
    for notice in ["readGrant", "inputsOnlyAlternative"] {
        if let Some(notice) = data.get(notice) {
            writeln!(
                out,
                "{}",
                notice["explanation"].as_str().unwrap_or_default()
            )?;
            write_yaml(&notice["yaml"], out)?;
        }
    }
    for moved in data["movedRecords"].as_array().into_iter().flatten() {
        writeln!(
            out,
            "Decide the reviewer's rows: {}",
            moved["explanation"].as_str().unwrap_or_default()
        )?;
    }
    if let Some(bypasses) = data["bypassPaths"].as_array() {
        for bypass in bypasses {
            writeln!(
                out,
                "Bypass: profile {} can {} {}. Review this mutationPolicy change:",
                bypass["profile"].as_str().unwrap_or_default(),
                bypass["operation"].as_str().unwrap_or_default(),
                bypass["recordType"].as_str().unwrap_or_default()
            )?;
            write_yaml(&bypass["mutationPolicy"], out)?;
        }
    }
    if data["outcome"] == "created" {
        writeln!(
            out,
            "Created in {}:",
            data["project"].as_str().unwrap_or_default()
        )?;
        out.write_all(CREATED_FILES.as_bytes())?;
    }
    writeln!(
        out,
        "{}: {}",
        data["outcome"].as_str().unwrap_or_default(),
        data["next"].as_str().unwrap_or_default()
    )
}

fn write_yaml(value: &Value, out: &mut (impl Write + ?Sized)) -> io::Result<()> {
    writeln!(
        out,
        "{}",
        serde_norway::to_string(value).map_err(io::Error::other)?
    )
}
pub(crate) fn configuration_report(
    error: &anyhow::Error,
) -> Option<&registry_platform_yaml::Report> {
    error.chain().find_map(|cause| {
        cause
            .downcast_ref::<registry_platform_yaml::Report>()
            .or_else(
                || match cause.downcast_ref::<registry_casework_core::ConfigLoadError>() {
                    Some(registry_casework_core::ConfigLoadError::Refused(report)) => Some(report),
                    _ => None,
                },
            )
    })
}
fn trusted_tempdir_in(parent: &std::path::Path) -> io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt as _;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o755))
        .tempdir_in(parent)
}

#[cfg(test)]
pub(crate) fn canonical_tempdir() -> tempfile::TempDir {
    trusted_tempdir_in(&std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap()
}
/// Write an executable shell stub and return only once it can be exec'd.
/// On Linux a concurrent test's fork can inherit the writer descriptor of a
/// freshly written file until its own exec closes it, and exec of that file
/// fails with ETXTBSY meanwhile. The stub must answer `--version` without side
/// effects; once that probe runs, no later exec of the stub can be refused.
#[cfg(all(test, unix))]
pub(crate) fn write_executable_stub(path: &std::path::Path, script: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, script).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    wait_until_executable(path);
}
#[cfg(all(test, unix))]
fn wait_until_executable(path: &std::path::Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    retry_while_busy(
        || ProcessCommand::new(path).arg("--version").output(),
        || std::time::Instant::now() < deadline,
    )
    .unwrap();
}
#[cfg(all(test, unix))]
fn retry_while_busy<T>(
    mut run: impl FnMut() -> io::Result<T>,
    mut keep_waiting: impl FnMut() -> bool,
) -> io::Result<T> {
    loop {
        match run() {
            Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy && keep_waiting() => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            result => return result,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    struct ClosedOutput;

    #[test]
    fn package_closure_is_explicit_and_preserves_the_legacy_request() {
        let temporary = canonical_tempdir();
        let project_path = temporary.path().join("unpaired");
        project::init(&project_path, "canonical-review").unwrap();
        let check = |options: &[&str]| {
            let mut args = vec![
                "caseworkctl".into(),
                "--format".into(),
                "json".into(),
                "check".into(),
                project_path.as_os_str().to_owned(),
            ];
            args.extend(options.iter().map(OsString::from));
            let (mut output, mut errors) = (Vec::new(), Vec::new());
            let exit = main_entry_with_posture_resolver(args, &mut output, &mut errors, |flag| {
                registry_platform_config::declared_from(flag, None)
            });
            assert!(errors.is_empty(), "{}", String::from_utf8_lossy(&errors));
            (exit, serde_json::from_slice::<Value>(&output).unwrap())
        };
        assert_eq!(check(&["--posture", "production"]).0, ExitCode::SUCCESS);
        let explicit = check(&["--posture", "production", "--require-package-closure"]);
        assert_eq!(explicit.0, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert_eq!(
            explicit.1["diagnostics"][0]["code"],
            "casework.context-provider.missing-description"
        );
        assert_eq!(explicit, check(&["--production"]));
        let development = check(&["--posture", "development", "--require-package-closure"]);
        assert_eq!(development.0, ExitCode::from(report::USAGE_EXIT));
        assert_eq!(
            development.1["diagnostics"][0]["code"],
            "platform.posture.conflict"
        );
    }

    impl Write for ClosedOutput {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn dev_is_not_a_command() {
        for args in [
            vec!["caseworkctl", "dev", "start", "/tmp/casework-project"],
            vec!["caseworkctl", "dev", "/tmp/casework-project"],
            vec!["caseworkctl", "__dev-supervisor"],
            vec!["caseworkctl", "__dev-service-guard"],
        ] {
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let exit = main_entry_from(args.iter().map(OsString::from), &mut stdout, &mut stderr);
            assert_eq!(exit, ExitCode::from(report::USAGE_EXIT), "{args:?}");
        }
        let help = Cli::command().render_help().to_string();
        assert!(
            !help.contains("retained standalone local session"),
            "{help}"
        );
    }

    #[test]
    fn init_next_step_points_at_rstack_dev_start() {
        let temp = tempfile::tempdir().unwrap();
        for template in templates::TEMPLATE_NAMES {
            let project = temp.path().join(template);
            let report = project::init(&project, template).unwrap();
            let next = report["next"].as_str().unwrap();
            assert!(next.contains("rstack dev start"), "{template}: {next}");
            assert!(!next.contains("caseworkctl dev"), "{template}: {next}");
            assert!(next.contains("dev.yaml"), "{template}: {next}");
            let read = |name: &str| {
                registry_platform_yaml::Reader::new(name)
                    .scan(&std::fs::read(project.join(name)).unwrap())
                    .unwrap()
                    .unwrap()
                    .to_json_value()
            };
            let plan = read("dev.yaml");
            let service = read("service.yaml");
            assert!(plan.get("products").is_none(), "{template}");
            assert_eq!(
                service["products"],
                json!({"casework": {"path": "."}}),
                "{template}"
            );
            assert!(
                plan["people"]
                    .as_object()
                    .unwrap()
                    .values()
                    .all(|person| person.get("tokenFixtures").is_none()),
                "{template}"
            );
            assert!(!project.join("dev-clients.yaml").exists(), "{template}");
            assert!(
                !project
                    .join(".casework/schemas/dev-clients.schema.json")
                    .exists(),
                "{template}"
            );
        }
    }

    #[test]
    fn unexpected_authoring_errors_are_value_free_internal_failures() {
        let error = anyhow::anyhow!("private-internal-sentinel");
        let (exit, diagnostic) = classify_failure(CommandKind::Authoring, &error);
        assert_eq!(exit, OPERATIONAL_FAILURE_EXIT);
        assert_eq!(diagnostic["code"], "caseworkctl.internal-error");
        assert!(!diagnostic.to_string().contains("private-internal-sentinel"));
        assert!(diagnostic["suggestedAction"]
            .as_str()
            .is_some_and(|action| !action.is_empty()));
    }

    #[cfg(unix)]
    #[test]
    fn a_busy_stub_is_retried_until_it_runs() {
        let mut attempts = 0;
        let result = retry_while_busy(
            || {
                attempts += 1;
                if attempts < 3 {
                    Err(io::ErrorKind::ExecutableFileBusy.into())
                } else {
                    Ok("ran")
                }
            },
            || true,
        );
        assert_eq!(result.unwrap(), "ran");
        assert_eq!(attempts, 3);
    }

    #[cfg(unix)]
    #[test]
    fn only_a_busy_stub_is_waited_for() {
        let error = retry_while_busy::<()>(
            || Err(io::ErrorKind::PermissionDenied.into()),
            || panic!("only an executable-busy failure may wait"),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        let error =
            retry_while_busy::<()>(|| Err(io::ErrorKind::ExecutableFileBusy.into()), || false)
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ExecutableFileBusy);
    }

    #[cfg(unix)]
    #[test]
    fn a_written_stub_answers_the_readiness_probe() {
        let directory = canonical_tempdir();
        let stub = directory.path().join("stub");
        write_executable_stub(&stub, "#!/bin/sh\nprintf '%s\\n' \"$1\"\n");
        let output = ProcessCommand::new(&stub)
            .arg("--version")
            .output()
            .unwrap();
        assert_eq!(output.stdout, b"--version\n");
    }

    /// The race [`write_executable_stub`] exists for, made deterministic: hold
    /// the stub open for writing exactly as a forked sibling would, and
    /// release it only after the first exec has been refused.
    ///
    /// Linux only. macOS executes a file that is open for writing, so the same
    /// test there would pass without the wait.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_stub_still_held_open_for_writing_is_waited_for() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = canonical_tempdir();
        let stub = directory.path().join("stub");
        std::fs::write(&stub, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();
        let held = std::fs::OpenOptions::new().write(true).open(&stub).unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(held);
        });
        wait_until_executable(&stub);
        assert!(ProcessCommand::new(&stub).status().unwrap().success());
    }

    #[test]
    fn a_usage_report_that_cannot_be_written_exits_operationally() {
        let exit = main_entry_from(
            ["caseworkctl", "--format=json", "check"].map(OsString::from),
            &mut ClosedOutput,
            &mut Vec::new(),
        );
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
    }

    #[test]
    fn help_that_cannot_be_written_exits_operationally() {
        let exit = main_entry_from(
            ["caseworkctl", "--help"].map(OsString::from),
            &mut ClosedOutput,
            &mut Vec::new(),
        );
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
    }

    #[test]
    fn human_usage_that_cannot_be_written_exits_operationally() {
        let exit = main_entry_from(
            ["caseworkctl", "check"].map(OsString::from),
            &mut Vec::new(),
            &mut ClosedOutput,
        );
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
    }

    #[test]
    fn an_existing_init_destination_is_a_typed_domain_refusal() {
        let directory = canonical_tempdir();
        let project = directory.path().join("existing");
        std::fs::create_dir(&project).unwrap();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let exit = main_entry_from(
            [
                OsString::from("caseworkctl"),
                OsString::from("--format=json"),
                OsString::from("init"),
                project.clone().into_os_string(),
            ],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert!(stderr.is_empty());
        let report: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(report["status"], "domain-refusal");
        assert_eq!(report["diagnostics"][0]["code"], "caseworkctl.refused");
        assert_eq!(report["diagnostics"][0]["path"], "runtime");
        assert!(project.read_dir().unwrap().next().is_none());
    }

    #[test]
    fn init_beside_a_service_says_how_to_join_it_and_leaves_agent_rules() {
        let service = canonical_tempdir();
        std::fs::write(service.path().join("service.yaml"), "").unwrap();
        let project = service.path().join("review");
        let run = |command: &str, project: &std::path::Path| {
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let exit = main_entry_from(
                [
                    OsString::from("caseworkctl"),
                    OsString::from("--format=json"),
                    OsString::from(command),
                    project.as_os_str().to_owned(),
                ],
                &mut stdout,
                &mut stderr,
            );
            (exit, serde_json::from_slice::<Value>(&stdout).unwrap())
        };
        let (exit, report) = run("init", &project);
        assert_eq!(exit, ExitCode::SUCCESS, "{report:#}");
        let next = report["next"].as_str().unwrap();
        assert!(next.contains("#run-several-products-together"), "{next}");
        let rules = std::fs::read_to_string(project.join("AGENTS.md")).unwrap();
        assert!(rules.contains("Run `caseworkctl check .`"), "{rules}");
        let (exit, report) = run("check", &project);
        assert_eq!(exit, ExitCode::SUCCESS, "{report:#}");

        let (exit, report) = run("init", service.path());
        assert_eq!(exit, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        let message = report["diagnostics"][0]["message"].as_str().unwrap();
        assert!(
            message.contains("give each product its own directory"),
            "{message}"
        );
    }

    #[test]
    fn provider_add_human_output_names_its_command_outcome() {
        let mut rendered = Vec::new();
        render_provider_add(
            &json!({
                "outcome":"changes-needed",
                "next":"Review the proposed source changes.",
                "changes":[],
                "deployment":[],
                "bypassPaths":[]
            }),
            &mut rendered,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(rendered).unwrap(),
            "changes-needed: Review the proposed source changes.\n"
        );
    }

    #[test]
    fn provider_add_human_output_names_a_record_that_leaves_the_reviewers_rows() {
        let mut rendered = Vec::new();
        render_provider_add(
            &json!({
                "outcome":"changes-needed",
                "next":"Review the proposed source changes.",
                "changes":[],
                "deployment":[],
                "bypassPaths":[],
                "movedRecords":[{
                    "recordType":"boat",
                    "field":"harbour",
                    "profile":"reviewer",
                    "explanation":"Action move-boat changes field harbour."
                }]
            }),
            &mut rendered,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(rendered).unwrap(),
            "Decide the reviewer's rows: Action move-boat changes field harbour.\nchanges-needed: Review the proposed source changes.\n"
        );
    }

    #[test]
    fn provider_add_human_failure_without_payload_prints_only_its_diagnostic() {
        let mut rendered = Vec::new();
        render_human(
            &json!({
                "ok":false,
                "command":"provider-add",
                "status":"domain-refusal",
                "diagnostics":[registry_platform_yaml::Diagnostic::error(
                    "casework.provider-add.invalid-breg-report",
                    "--breg-project",
                    "The BReg report was refused.",
                    "Inspect the BReg project, then retry.",
                )]
            }),
            &mut rendered,
        )
        .unwrap();
        let rendered = String::from_utf8(rendered).unwrap();
        assert!(rendered.contains("The BReg report was refused."));
        assert!(!rendered.lines().any(|line| line.trim() == ":"));
    }

    #[test]
    fn serve_refuses_explicit_human_format_before_starting_the_runtime() {
        for arguments in [
            vec![
                OsString::from("caseworkctl"),
                OsString::from("--format"),
                OsString::from("human"),
                OsString::from("serve"),
                OsString::from("--runtime-config"),
                OsString::from("/tmp/runtime.yaml"),
                OsString::from("--casework-bin"),
                OsString::from("/definitely/missing-casework"),
            ],
            vec![
                OsString::from("caseworkctl"),
                OsString::from("serve"),
                OsString::from("--runtime-config"),
                OsString::from("/tmp/runtime.yaml"),
                OsString::from("--casework-bin"),
                OsString::from("/definitely/missing-casework"),
                OsString::from("--format"),
                OsString::from("human"),
            ],
        ] {
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let result = main_entry_from(arguments, &mut stdout, &mut stderr);

            assert_eq!(result, ExitCode::from(report::USAGE_EXIT));
            assert!(stdout.is_empty());
            let refusal = String::from_utf8(stderr).unwrap();
            assert!(refusal.contains("--format does not apply to the serve command"));
        }
    }
    #[test]
    fn removed_commands_are_not_exposed() {
        for name in ["source", "attempt", "retention", "simulate"] {
            assert!(Cli::try_parse_from(["caseworkctl", name]).is_err());
        }
    }
    #[test]
    fn api_and_connection_commands_are_exposed() {
        assert!(Cli::try_parse_from([
            "caseworkctl",
            "api",
            "/ready",
            "project",
            "--url",
            "https://casework.example.test",
            "--header",
            "@header.txt",
        ])
        .is_ok());
        assert!(
            Cli::try_parse_from(["caseworkctl", "api", "/ready", "--client", "staff",]).is_err()
        );
        assert!(Cli::try_parse_from([
            "caseworkctl",
            "connection",
            "add",
            "staging",
            "--url",
            "https://casework.example.test",
            "--anonymous",
            "--access-profile",
            "staff-reviewers",
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["caseworkctl", "connection", "list",]).is_ok());
    }
    #[test]
    fn api_refuses_report_format_before_resolving_a_connection() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(
            [
                OsString::from("caseworkctl"),
                OsString::from("--format=json"),
                OsString::from("api"),
                OsString::from("/ready"),
                OsString::from("--url"),
                OsString::from("http://127.0.0.1:9"),
            ],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, ExitCode::from(report::USAGE_EXIT));
        assert!(stdout.is_empty());
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(
            stderr.contains("HTTP response is written to stdout unchanged"),
            "{stderr}"
        );
        assert!(!stderr.contains("\"diagnostics\""), "{stderr}");
    }
    #[test]
    fn package_requires_one_output_mode_before_project_io() {
        use clap::error::ErrorKind;
        for (arguments, expected) in [
            (
                vec!["caseworkctl", "package", "missing-project"],
                ErrorKind::MissingRequiredArgument,
            ),
            (
                vec![
                    "caseworkctl",
                    "package",
                    "missing-project",
                    "--output",
                    "package",
                    "--dry-run",
                ],
                ErrorKind::ArgumentConflict,
            ),
        ] {
            assert_eq!(Cli::try_parse_from(arguments).unwrap_err().kind(), expected);
        }
        for arguments in [
            vec![
                "caseworkctl",
                "package",
                "missing-project",
                "--output",
                "package",
            ],
            vec!["caseworkctl", "package", "missing-project", "--dry-run"],
        ] {
            assert!(Cli::try_parse_from(arguments).is_ok());
        }
    }
    #[test]
    fn human_configuration_refusal_includes_positions_notes_and_summary() {
        let temp = canonical_tempdir();
        let project = temp.path().join("duplicate");
        project::init(&project, "standalone-decision").unwrap();
        std::fs::write(
            project.join("casework.yaml"),
            format!("{}\nduplicate: 1\nduplicate: 2\n", project::STANDALONE_YAML),
        )
        .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let result = main_entry_from(
            [
                OsString::from("caseworkctl"),
                OsString::from("check"),
                project.into_os_string(),
            ],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(result, ExitCode::from(1));
        assert!(stdout.is_empty());
        let human = String::from_utf8(stderr).unwrap();
        assert!(human.contains("error[yaml.duplicate-key]"), "{human}");
        assert!(human.contains(" /duplicate\n"), "{human}");
        assert!(human.contains("  next:"), "{human}");
        assert!(human.contains("  note:"), "{human}");
        assert!(human.contains("1 error, 0 warnings in 1 file"), "{human}");
        assert!(!human.contains("\"diagnostics\":"), "{human}");
    }
    #[test]
    fn canonical_review_template_embeds_the_owner_project_and_context_schema() {
        let temp = canonical_tempdir();
        let project = temp.path().join("canonical");
        project::init(&project, "canonical-review").unwrap();
        for (name, bytes) in [
            ("casework.yaml", include_bytes!("../../../products/casework/examples/canonical-review/casework.yaml").as_slice()),
            ("schemas/correct-address.schema.json", include_bytes!("../../../products/casework/examples/canonical-review/schemas/correct-address.schema.json").as_slice()),
            ("approve-task.sh", include_bytes!("../../../products/casework/examples/canonical-review/approve-task.sh").as_slice()),
        ] {
            assert_eq!(std::fs::read(project.join(name)).unwrap(), bytes, "{name}");
        }
        project::load_and_check_policy(&project).unwrap();
        for name in ["casework.yaml", "runtime.example.yaml"] {
            let text = std::fs::read_to_string(project.join(name)).unwrap();
            let schema = text
                .lines()
                .next()
                .unwrap()
                .strip_prefix("# yaml-language-server: $schema=")
                .unwrap();
            assert!(project.join(schema).is_file(), "{name}");
        }
    }

    /// The canonical BReg-bound project with one task template whose
    /// `subjects` need task-grant context.
    fn canonical_with_subject_template(declare_on_provider: bool) -> (tempfile::TempDir, PathBuf) {
        let temp = canonical_tempdir();
        let project = temp.path().join("canonical");
        project::init(&project, "canonical-review").unwrap();
        let path = project.join("casework.yaml");
        let mut yaml = std::fs::read_to_string(&path).unwrap();
        if declare_on_provider {
            yaml = yaml
                .replace(
                    "    capabilities: [human-display, service-status]\n",
                    "    capabilities: [human-display, service-status, task-grant-context]\n",
                )
                .replace(
                    "      service-status: casework-review-status\n",
                    "      service-status: casework-review-status\n      task-grant-context: casework-task-context\n",
                );
        }
        yaml.push_str(
            "teams:
  facility-reviewers:
    label: Facility reviewers
    serves: [facility-addresses]
    memberProfiles: [staff]
    supervisorProfiles: [supervisor]
taskTemplates:
  address-summary:
    version: \"1\"
    label: Prepare an address summary
    eligibleTeams: [facility-reviewers]
    eligibleProfiles: [staff]
    source: facility-registry
    reviewPolicies: [facility-address-review]
    agent: {issuer: https://agent.example.test, subject: summary-agent}
    client: summary-client
    resource: urn:breg:facility-registry
    scopes: [registry:facility:read]
    purpose: prepare-summary
    bounds: {type: breg, permissions: [{collection: facilities, operations: [get]}]}
    subjects: {facility: facilityId}
    lifetimeSeconds: 900
",
        );
        std::fs::write(&path, yaml).unwrap();
        (temp, project)
    }

    fn json_check(project: &std::path::Path) -> (ExitCode, Value) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = main_entry_from(
            [
                OsString::from("caseworkctl"),
                OsString::from("--format"),
                OsString::from("json"),
                OsString::from("check"),
                project.as_os_str().to_owned(),
            ],
            &mut out,
            &mut err,
        );
        assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
        (exit, serde_json::from_slice(&out).unwrap())
    }

    #[test]
    fn check_accepts_task_grant_subjects_when_the_breg_provider_declares_the_capability() {
        let (_temp, project) = canonical_with_subject_template(true);
        let (exit, report) = json_check(&project);
        assert_eq!(exit, ExitCode::SUCCESS, "{report}");
        assert_eq!(report["ok"], true, "{report}");
        assert_eq!(report["diagnostics"], json!([]), "{report}");
    }

    #[test]
    fn check_names_the_template_when_its_provider_does_not_declare_task_grant_context() {
        let (_temp, project) = canonical_with_subject_template(false);
        let (exit, report) = json_check(&project);
        assert_eq!(exit, ExitCode::from(1), "{report}");
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1, "{report}");
        assert_eq!(
            diagnostics[0]["code"],
            "casework.task-template.provider-capability"
        );
        assert_eq!(
            diagnostics[0]["path"],
            "/taskTemplates/address-summary/subjects"
        );
    }

    #[test]
    fn init_files_select_existing_local_editor_schemas() {
        let temp = canonical_tempdir();
        let project = temp.path().join("editor");
        project::init(&project, "standalone-decision").unwrap();
        for name in ["casework.yaml", "runtime.example.yaml"] {
            let text = std::fs::read_to_string(project.join(name)).unwrap();
            let schema = text
                .lines()
                .next()
                .unwrap()
                .strip_prefix("# yaml-language-server: $schema=")
                .unwrap();
            assert!(
                project.join(schema).is_file(),
                "{name} selects absent schema {schema}"
            );
            let document: Value =
                serde_json::from_slice(&std::fs::read(project.join(schema)).unwrap()).unwrap();
            assert!(
                document["$id"].as_str().is_some(),
                "{name} schema has no identity"
            );
        }
    }
    #[test]
    fn starter_compiles_and_generates_bindings() {
        let temp = canonical_tempdir();
        let project = temp.path().join("standalone");
        project::init(&project, "standalone-decision").unwrap();
        project::check(&project, false, false).unwrap();
        project::test(&project, false).unwrap();
        project_types::generate(&project, &temp.path().join("types")).unwrap();
    }

    #[test]
    fn init_scaffolds_pass_runtime_check_at_default_production_posture() {
        for template in templates::TEMPLATE_NAMES {
            let temp = canonical_tempdir();
            let project = temp.path().join(template);
            project::init(&project, template).unwrap();
            let runtime = project.join("runtime.example.yaml");
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let exit = main_entry_with_posture_resolver(
                [
                    OsString::from("caseworkctl"),
                    OsString::from("--format"),
                    OsString::from("json"),
                    OsString::from("check"),
                    project.as_os_str().to_owned(),
                    OsString::from("--runtime-config"),
                    runtime.as_os_str().to_owned(),
                ],
                &mut out,
                &mut err,
                |flag| registry_platform_config::declared_from(flag, None),
            );
            assert!(
                err.is_empty(),
                "{template}: {}",
                String::from_utf8_lossy(&err)
            );
            let report: Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(exit, ExitCode::SUCCESS, "{template}: {report}");
            assert_eq!(report["ok"], true, "{template}: {report}");
            assert_eq!(
                report["posture"]["value"], "production",
                "{template}: {report}"
            );
            assert_eq!(report["diagnostics"], json!([]), "{template}: {report}");
        }
    }
}
