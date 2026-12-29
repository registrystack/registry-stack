// SPDX-License-Identifier: Apache-2.0

//! `adapterctl`, the Registry Stack Adapter authoring and operator tooling.
//!
//! This crate owns the `adapterctl` binary. Its commands: `check`, the
//! offline check over authored artifacts (project, profile, pack, fixtures,
//! and with `--runtime-config` the runtime config); `job check`, the offline
//! compile of one ingestion job; `provision`, the creation of the roles and the database the runtime file names; `job lock`, the job's pin rewriter; `mapping check`, `mapping generate`, and
//! `mapping preview`, the checks, script generator, and offline preview of
//! an `AdapterMapping` model; `project lock`, the pin rewriter; `schemas`, the generator and drift gate of the Adapter format
//! JSON Schemas; `compile`, the per-deployment contract compiler;
//! `fixtures replay`, the offline replay of a project's fixture suites
//! against its compiled contract; and `verify --live`, the probe that
//! drives one constant-determined send per binding against the
//! destination the runtime names. It reads the same
//! source-neutral model the runtime serves, so an artifact `adapterctl
//! check` accepts is one the runtime can interpret.

mod check;
mod compile;
mod fixtures;
mod identity_facts;
mod job;
mod job_provision;
mod job_runtime;
mod mapping;
mod payment_fixtures;
mod payments;
mod project;
mod provision;
mod report;
mod schemas;
mod verify;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use registry_adapter::engine::load::posture_member;
use registry_platform_config::starter::{StarterProduct, AGENT_RULES_FILE};
use registry_platform_yaml::Report;
use serde_json::{json, Value};
use std::ffi::{OsStr, OsString};
use std::io;
use std::process::ExitCode;

use report::{failure, failure_status, DOMAIN_REFUSAL_EXIT, OPERATIONAL_FAILURE_EXIT, USAGE_EXIT};

#[derive(Debug, Parser)]
#[command(
    name = "adapterctl",
    version = registry_platform_buildinfo::DISPLAY_VERSION,
    about = "Registry Stack Adapter authoring and operator tooling",
    long_about = "Registry Stack Adapter authoring and operator tooling.\n\n\
Registry Adapter keeps no activation ledger and has no package activation step, so `adapterctl` has no `status` subcommand. Validate authored files with a runtime file offline using `adapterctl check <PROJECT> --runtime-config <FILE>` or `adapterctl job check <PACK> <JOB> --runtime-config <FILE>` (passing paired `--profile <FILE>` and `--project-file <FILE>` when outside the pack). Query `/ready` on the running `adapter serve` listener to confirm local readiness and declared posture. The ingestion job host (`adapter-job`) exposes `/ready` only during `adapter-job pass --loop` with the `job-hook` feature and `hookIngress` configured. One-shot runs and interval-only loops open no `/ready` listener."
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
    /// Write a local Adapter starter and its development plan.
    Init {
        /// New directory to create.
        directory: std::path::PathBuf,
    },
    #[command(name = registry_rstack_dev::COMMAND, hide = true)]
    RstackDev(registry_rstack_dev::Args),
    /// Check an authored adapter project, its pinned profile and pack, and
    /// its fixtures, offline, and print the findings.
    Check(check::CheckArgs),
    Generate(identity_facts::GenerateArgs),
    /// Operate one authored ingestion job.
    Job(job::JobArgs),
    /// Check a mapping model, generate its Rhai script, or preview the
    /// script over sample inputs.
    Mapping(mapping::MappingArgs),
    /// Operate one authored adapter project.
    Project(project::ProjectArgs),
    /// Check typed payment connections or export their fixed operation contract.
    Payments(payments::PaymentsArgs),
    /// Create the roles and the database the runtime file names, or print the SQL.
    Provision(provision::ProvisionCommandArgs),
    /// Write the generated JSON Schemas of every Adapter format, or
    /// check the committed ones for drift.
    Schemas(schemas::SchemasArgs),
    /// Compile the deployment's concrete OpenAPI contract beside the
    /// project, or check the written one for drift.
    Compile(compile::CompileArgs),
    /// Replay the project's fixture suites, offline.
    Fixtures(fixtures::FixturesArgs),
    /// Drive one constant-determined send per binding against the
    /// destination the runtime names, live.
    Verify(verify::VerifyArgs),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum OutputFormat {
    #[default]
    Human,
    Json,
}

/// Entry point behind the thin `main.rs`, so tests can run it in process.
pub fn main_entry() -> ExitCode {
    registry_cli_report::install_panic_hook(
        registry_cli_report::Identity {
            binary: "adapterctl",
            api_version: report::ADAPTER_CTL_REPORT_API_VERSION,
            kind: report::ADAPTER_CTL_REPORT_KIND,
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

/// The next step for a command line clap refused.
const USAGE_ACTION: &str =
    "Run adapterctl --help, or the command with --help, and retry with the documented arguments.";

/// Run one invocation against the given streams.
pub fn main_entry_from<I, T>(
    args: I,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let args = args.into_iter().map(Into::into).collect::<Vec<_>>();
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
                if write_failure(&usage_failure(message), OutputFormat::Json, stdout, stderr)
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
    let Cli { format, command } = cli;
    match &command {
        Command::Provision(args) => {
            return provision(&args.shared, Some(args), format, stdout, stderr, false)
        }
        Command::Job(job::JobArgs {
            command: job::JobCommand::Provision(args),
        }) => return provision(args, None, format, stdout, stderr, true),
        _ => {}
    }
    if let Command::RstackDev(args) = command {
        return registry_rstack_dev::run(args, stdout, stderr);
    }
    let command_name = match &command {
        Command::Init { .. } => "init",
        Command::RstackDev(_) => unreachable!("development runner handles its own output"),
        Command::Check(_) => "check",
        Command::Generate(args) => identity_facts::command_name(args),
        Command::Job(job) => match job.command {
            job::JobCommand::Check(_) => "job check",
            job::JobCommand::Lock(_) => "job lock",
            job::JobCommand::Provision(_) => unreachable!("provision writes its own report above"),
        },
        Command::Mapping(mapping) => mapping::command_name(&mapping.command),
        Command::Project(project) => match project.command {
            project::ProjectCommand::Lock(_) => "project lock",
        },
        Command::Provision(_) => "provision",
        Command::Schemas(_) => "schemas",
        Command::Payments(args) => payments::command_name(&args.command),
        Command::Compile(_) => "compile",
        Command::Fixtures(fixtures) => match fixtures.command {
            fixtures::FixturesCommand::Replay(_) => "fixtures replay",
        },
        Command::Verify(_) => "verify",
    };
    let outcome = match command {
        Command::Init { directory } => match init(&directory) {
            Ok(()) => {
                let checked = Report::new(vec![]);
                let mut report = json!({
                    "ok": true,
                    "command": command_name,
                    "status": "initialized",
                    "directory": directory,
                    "diagnostics": [],
                    "nextStep": format!("rstack dev start {}", directory.display()),
                });
                if let Some(note) = STARTER.join_parent_service(&directory) {
                    report["existingService"] = json!(note);
                }
                write_success(&report, &checked, format, stdout)
            }
            Err(error) => {
                let exit = DOMAIN_REFUSAL_EXIT;
                let report = failure(
                    command_name,
                    exit,
                    vec![json!({
                        "severity": "error",
                        "code": "adapterctl.init.refused",
                        "artifact": "filesystem",
                        "path": directory,
                        "message": error,
                        "suggestedAction": "Choose a new directory under an existing writable parent.",
                    })],
                );
                write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(exit))
            }
        },
        Command::RstackDev(_) => unreachable!("development runner handles its own output"),
        Command::Check(args) => check_command(args, format, command_name, stdout, stderr),
        Command::Generate(args) => identity_facts::run(args, format, stdout, stderr),
        Command::Job(job) => match job.command {
            job::JobCommand::Check(args) => job_command(args, format, command_name, stdout, stderr),
            job::JobCommand::Lock(args) => {
                job_lock_command(args, format, command_name, stdout, stderr)
            }
            job::JobCommand::Provision(_) => unreachable!("provision writes its own report above"),
        },
        Command::Mapping(args) => mapping_command(args, format, command_name, stdout, stderr),
        Command::Project(args) => project_command(args, format, command_name, stdout, stderr),
        Command::Provision(_) => unreachable!("provision writes its own report above"),
        Command::Schemas(args) => schemas_command(args, format, command_name, stdout, stderr),
        Command::Payments(args) => payments_command(args, format, command_name, stdout, stderr),
        Command::Compile(args) => compile_command(args, format, command_name, stdout, stderr),
        Command::Fixtures(args) => fixtures_command(args, format, command_name, stdout, stderr),
        Command::Verify(args) => verify_command(args, format, command_name, stdout, stderr),
    };
    match outcome {
        Ok(exit) => exit,
        Err(()) => output_failed(stderr),
    }
}

const STARTER: StarterProduct = StarterProduct {
    tool: "adapterctl",
    name: "Registry Adapter",
    manifest: "project.yaml",
    page: "configure/adapter.md",
    check: "adapterctl check .",
    entry: "adapter: {path: DIRECTORY}",
};

fn init(directory: &std::path::Path) -> Result<(), String> {
    registry_rstack_dev::write_starter(
        directory,
        &[
            (
                "project.yaml",
                include_bytes!("../../../products/adapter/examples/facade-recovery/project.yaml"),
            ),
            (
                "profile.yaml",
                include_bytes!("../../../products/adapter/profiles/breg-records/profile.yaml"),
            ),
            (
                "pack.yaml",
                include_bytes!("../../../products/adapter/examples/facade-recovery/pack.yaml"),
            ),
            (
                "fixtures/recovery.yaml",
                include_bytes!("../../../products/adapter/examples/facade-recovery/fixture.yaml"),
            ),
            (
                "runtime.example.yaml",
                include_bytes!(
                    "../../../products/adapter/examples/dev-starter/runtime.example.yaml"
                ),
            ),
            (
                "service.yaml",
                include_bytes!("../../../products/adapter/examples/dev-starter/service.yaml"),
            ),
            (
                "dev.yaml",
                include_bytes!("../../../products/adapter/examples/dev-starter/dev.yaml"),
            ),
            (
                "dev-journeys.yaml",
                include_bytes!("../../../products/adapter/examples/dev-starter/dev-journeys.yaml"),
            ),
            (AGENT_RULES_FILE, STARTER.agent_rules().as_bytes()),
        ],
    )
    .map_err(|error| {
        let note = STARTER
            .join_existing_service(directory)
            .map_or_else(String::new, |note| format!("; {note}"));
        format!("{error:#}{note}")
    })
}

/// Runs the shared `provision` command, which writes its own report and sets
/// its own exit code. The global `--format` selects its report as it selects
/// every other command's.
fn provision(
    args: &registry_platform_provision::ProvisionArgs,
    deployment: Option<&provision::ProvisionCommandArgs>,
    format: OutputFormat,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
    job_store: bool,
) -> ExitCode {
    let (tool, command) = if job_store {
        ("adapterctl job", "job provision")
    } else {
        ("adapterctl", "provision")
    };
    let declared = match check_posture(args.posture.as_deref(), false) {
        Ok(declared) => declared,
        Err((code, message, action)) => {
            return write_posture_usage(command, format, stdout, stderr, code, message, action)
                .unwrap_or_else(|()| output_failed(stderr));
        }
    };
    let shared = match format {
        OutputFormat::Human => registry_platform_provision::cli::OutputFormat::Human,
        OutputFormat::Json => registry_platform_provision::cli::OutputFormat::Json,
    };
    if job_store {
        registry_platform_provision::run_provision_in_section(
            tool,
            "store",
            registry_platform_buildinfo::DISPLAY_VERSION,
            args,
            shared,
            declared,
            |path| job_provision::load(path, declared),
        )
    } else {
        let needs = check::deployment_state_needs(
            deployment.and_then(|deployment| deployment.project.as_deref()),
            deployment.and_then(|deployment| deployment.payments_config.as_deref()),
            declared,
        );
        let loaded =
            match needs.and_then(|needs| provision::load(&args.runtime_config, declared, needs)) {
                Ok(provision::Provisioned::Nothing(reason)) => {
                    return registry_platform_provision::report_nothing_to_provision(
                        "adapter",
                        reason,
                        registry_platform_buildinfo::DISPLAY_VERSION,
                        shared,
                        declared,
                    );
                }
                Ok(provision::Provisioned::Database(input)) => Ok(input),
                Err(diagnostics) => Err(diagnostics),
            };
        registry_platform_provision::run_provision(
            tool,
            registry_platform_buildinfo::DISPLAY_VERSION,
            args,
            shared,
            declared,
            |_| loaded,
        )
    }
}

fn usage_failure(message: String) -> Value {
    failure(
        "usage",
        USAGE_EXIT,
        vec![json!({
            "severity": "error",
            "code": "adapterctl.usage-invalid",
            "artifact": "command-arguments",
            "path": "arguments",
            "message": message,
            "suggestedAction": USAGE_ACTION,
        })],
    )
}

fn payments_command(
    args: payments::PaymentsArgs,
    format: OutputFormat,
    command_name: &'static str,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, ()> {
    let posture = match &args.command {
        payments::PaymentsCommand::Check {
            posture,
            production,
            ..
        } => Some((posture.as_deref(), *production)),
        payments::PaymentsCommand::Contract { posture, .. }
        | payments::PaymentsCommand::Fixtures {
            command: payments::PaymentsFixturesCommand::Replay { posture, .. },
        } => Some((posture.as_deref(), false)),
        payments::PaymentsCommand::CheckPack { .. } => None,
    };
    let declared = match posture
        .map(|(flag, production)| check_posture(flag, production))
        .transpose()
    {
        Ok(Some(declared)) => declared,
        Ok(None) => registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
        Err((code, message, action)) => {
            return write_posture_usage(
                command_name,
                format,
                stdout,
                stderr,
                code,
                message,
                action,
            );
        }
    };
    let run = payments::run(&args.command, declared);
    let exit = if run.unavailable {
        OPERATIONAL_FAILURE_EXIT
    } else if refused(run.checked.diagnostics(), run.deny_warnings) {
        DOMAIN_REFUSAL_EXIT
    } else {
        0
    };
    let mut value = run.value;
    if posture.is_some() {
        value["posture"] = posture_member(declared);
    }
    value["ok"] = json!(exit == 0);
    value["status"] = json!(if exit == 0 {
        "complete"
    } else {
        failure_status(exit)
    });
    value["command"] = json!(command_name);
    value["diagnostics"] = run.checked.to_json_value();
    value["filesChecked"] = json!(1);
    if exit == 0 {
        write_success(&value, &run.checked, format, stdout)
    } else {
        write_configuration_report(&run.checked, command_name, format, value, stdout, stderr)
            .map(|()| ExitCode::from(exit))
    }
}

/// Whether the check verdict refuses: any error always refuses, and with
/// `--deny-warnings` a warning refuses too.
fn refused(diagnostics: &[registry_platform_yaml::Diagnostic], deny_warnings: bool) -> bool {
    diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == registry_platform_yaml::Severity::Error)
        || (deny_warnings && registry_platform_config::has_denied_warnings(diagnostics))
}

/// Run `check` and write its verdict: a complete report, a refusal carrying
/// the findings, or a failure naming the broken environment.
fn check_command(
    args: check::CheckArgs,
    format: OutputFormat,
    command_name: &'static str,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, ()> {
    let declared = match check_posture(args.posture.as_deref(), args.production) {
        Ok(declared) => declared,
        Err((code, message, action)) => {
            return write_posture_usage(
                command_name,
                format,
                stdout,
                stderr,
                code,
                message,
                action,
            );
        }
    };
    let run = match check::run(&args, declared) {
        Ok(run) => run,
        Err(check::CheckFailure::Io { path, source }) => {
            let exit = OPERATIONAL_FAILURE_EXIT;
            let mut report = failure(
                command_name,
                exit,
                vec![json!({
                    "severity": "error",
                    "code": "adapterctl.io-failure",
                    "artifact": "filesystem",
                    "path": path,
                    "message": format!("the file could not be read: {source}"),
                    "suggestedAction": "Correct the path or permissions, then retry.",
                })],
            );
            report["posture"] = posture_member(declared);
            return write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(exit));
        }
    };
    let errors = refused(&run.diagnostics, args.deny_warnings);
    let settings = serde_json::to_value(run.explicit_production_settings).map_err(|_| ())?;
    if errors {
        let mut checked = Report::new(run.diagnostics);
        checked.set_files_checked(run.files_checked);
        let exit = DOMAIN_REFUSAL_EXIT;
        let envelope = json!({
            "ok": false,
            "command": command_name,
            "status": failure_status(exit),
            "diagnostics": checked.to_json_value(),
            "filesChecked": run.files_checked,
            "posture": posture_member(declared),
            "explicitProductionSettings": settings,
        });
        return write_configuration_report(
            &checked,
            command_name,
            format,
            envelope,
            stdout,
            stderr,
        )
        .map(|()| ExitCode::from(exit));
    }
    let mut checked = Report::new(run.diagnostics);
    checked.set_files_checked(run.files_checked);
    let mut envelope = json!({
        "ok": true,
        "command": command_name,
        "status": "complete",
        "project": run.project,
        "posture": posture_member(declared),
        "explicitProductionSettings": settings,
        "filesChecked": run.files_checked,
        "diagnostics": checked.to_json_value(),
    });
    if let Some(note) = run.database_note {
        // An informational note, not a finding: a declared database a
        // read-only deployment never uses fails no strict mode.
        envelope["database"] = json!(note);
    }
    if run.fixtures_checked > 0 {
        // The fixture pass checked the contracts only; the send-by-send
        // replay activates with the route engine. The
        // field says so, so a green pass is not read as a route test.
        envelope["fixtures"] = json!("contracts only, replay not run");
    }
    write_success(&envelope, &checked, format, stdout)
}

fn check_posture(
    flag: Option<&str>,
    production: bool,
) -> Result<registry_platform_config::DeclaredPosture, (&'static str, &'static str, &'static str)> {
    if production && flag == Some("development") {
        return Err((
            "platform.posture.conflict",
            "--production and --posture development contradict each other",
            "Use one of them.",
        ));
    }
    registry_platform_config::declared_with_production_alias(flag, production)
        .map_err(|error| (error.code(), error.message(), error.suggested_action()))
}

#[allow(clippy::too_many_arguments)]
fn write_posture_usage(
    command: &str,
    format: OutputFormat,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
    code: &str,
    message: &str,
    action: &str,
) -> Result<ExitCode, ()> {
    let report = failure(
        command,
        report::USAGE_EXIT,
        vec![json!({
            "severity": "error", "code": code, "message": message, "suggestedAction": action,
        })],
    );
    write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(report::USAGE_EXIT))
}

/// Run `job check` and write its verdict: the compiled artifacts, a
/// refusal carrying the compile's own diagnostics, or a failure naming
/// the broken environment.
fn job_command(
    args: job::JobCheckArgs,
    format: OutputFormat,
    command_name: &'static str,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, ()> {
    let declared = match check_posture(args.posture.as_deref(), false) {
        Ok(declared) => declared,
        Err((code, message, action)) => {
            return write_posture_usage(
                command_name,
                format,
                stdout,
                stderr,
                code,
                message,
                action,
            );
        }
    };
    match job::run(&args, declared) {
        Ok(run) if refused(&run.warnings, args.deny_warnings) => {
            let mut checked = Report::new(run.warnings);
            checked.set_files_checked(run.files_checked);
            let exit = DOMAIN_REFUSAL_EXIT;
            let mut diagnostics = checked.to_json_value();
            mapping::annotate(&mut diagnostics, &run.annotations);
            let envelope = json!({
                "ok": false,
                "command": command_name,
                "posture": posture_member(declared),
                "status": failure_status(exit),
                "diagnostics": diagnostics,
            });
            write_configuration_report(&checked, command_name, format, envelope, stdout, stderr)
                .map(|()| ExitCode::from(exit))
        }
        Ok(run) => {
            let mut checked = Report::new(run.warnings);
            checked.set_files_checked(run.files_checked);
            let mut diagnostics = checked.to_json_value();
            mapping::annotate(&mut diagnostics, &run.annotations);
            let mut report = json!({
                "command": command_name,
                "posture": posture_member(declared),
                "pack": run.pack,
                "job": run.job,
                "runtime": run.runtime,
                "filesChecked": run.files_checked,
                "diagnostics": diagnostics,
                "compiled": "validated offline; no send ran and no read executed",
            });
            report["ok"] = json!(true);
            report["status"] = json!("complete");
            write_success(&report, &checked, format, stdout)
        }
        Err(job::JobCheckFailure::Io { path, source }) => {
            let exit = OPERATIONAL_FAILURE_EXIT;
            let mut report = failure(
                command_name,
                exit,
                vec![json!({
                    "severity": "error",
                    "code": "adapterctl.io-failure",
                    "artifact": "filesystem",
                    "path": path,
                    "message": format!("the file could not be read: {source}"),
                    "suggestedAction": "Correct the path or permissions, then retry.",
                })],
            );
            report["posture"] = posture_member(declared);
            write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(exit))
        }
        Err(job::JobCheckFailure::Refused { diagnostics, .. }) => {
            let exit = if diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == registry_platform_config::UNAVAILABLE_CODE)
            {
                OPERATIONAL_FAILURE_EXIT
            } else {
                DOMAIN_REFUSAL_EXIT
            };
            let mut checked = Report::new(diagnostics);
            checked.set_files_checked(0);
            let envelope = json!({
                "ok": false,
                "command": command_name,
                "posture": posture_member(declared),
                "status": failure_status(exit),
                "diagnostics": checked.to_json_value(),
            });
            write_configuration_report(&checked, command_name, format, envelope, stdout, stderr)
                .map(|()| ExitCode::from(exit))
        }
    }
}

/// Run `job lock` and write its verdict: the rewritten pins, a refusal
/// carrying the findings, or a failure naming the broken environment.
fn job_lock_command(
    args: job::JobLockArgs,
    format: OutputFormat,
    command_name: &'static str,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, ()> {
    let run = match job::run_lock(&args) {
        Ok(run) => run,
        Err(project::LockFailure::Io { path, source }) => {
            let exit = OPERATIONAL_FAILURE_EXIT;
            let report = failure(
                command_name,
                exit,
                vec![json!({
                    "severity": "error",
                    "code": "adapterctl.io-failure",
                    "artifact": "filesystem",
                    "path": path,
                    "message": format!("the file could not be read or written: {source}"),
                    "suggestedAction": "Correct the path or permissions, then retry.",
                })],
            );
            return write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(exit));
        }
    };
    let errors = refused(&run.diagnostics, false);
    let mut checked = Report::new(run.diagnostics);
    checked.set_files_checked(run.files_checked);
    if errors {
        let exit = DOMAIN_REFUSAL_EXIT;
        let envelope = json!({
            "ok": false,
            "command": command_name,
            "status": failure_status(exit),
            "diagnostics": checked.to_json_value(),
            "filesChecked": run.files_checked,
        });
        return write_configuration_report(
            &checked,
            command_name,
            format,
            envelope,
            stdout,
            stderr,
        )
        .map(|()| ExitCode::from(exit));
    }
    let mut envelope = json!({
        "ok": true,
        "command": command_name,
        "status": "complete",
        "job": run.job,
        "filesChecked": run.files_checked,
        "diagnostics": checked.to_json_value(),
    });
    if let Some(mapping) = run.mapping {
        envelope["mapping"] = json!(mapping.as_str());
    }
    if let Some(pack) = run.pack {
        envelope["pack"] = json!(pack.as_str());
    }
    write_success(&envelope, &checked, format, stdout)
}

/// Run a `mapping` subcommand and write its verdict: the command's report, a
/// refusal carrying the findings, or a failure naming the broken environment.
fn mapping_command(
    args: mapping::MappingArgs,
    format: OutputFormat,
    command_name: &'static str,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, ()> {
    let refusal = |diagnostics,
                   files_checked,
                   members: Vec<(&'static str, Value)>,
                   annotations: &[mapping::Annotation],
                   stdout: &mut dyn io::Write,
                   stderr: &mut dyn io::Write| {
        let mut checked = Report::new(diagnostics);
        checked.set_files_checked(files_checked);
        let exit = DOMAIN_REFUSAL_EXIT;
        let mut diagnostics = checked.to_json_value();
        mapping::annotate(&mut diagnostics, annotations);
        let mut envelope = json!({
            "ok": false,
            "command": command_name,
            "status": failure_status(exit),
            "diagnostics": diagnostics,
            "filesChecked": files_checked,
        });
        for (key, value) in members {
            envelope[key] = value;
        }
        // A refused preview still lists what each sample gave.
        if format == OutputFormat::Human {
            write_preview_results(&envelope, stdout).map_err(|_| ())?;
        }
        write_configuration_report(&checked, command_name, format, envelope, stdout, stderr)
            .map(|()| ExitCode::from(exit))
    };
    match mapping::run(&args.command) {
        Ok(run) if refused(&run.warnings, run.deny_warnings) => refusal(
            run.warnings,
            run.files_checked,
            run.members,
            &run.annotations,
            stdout,
            stderr,
        ),
        Ok(run) => {
            let mut checked = Report::new(run.warnings);
            checked.set_files_checked(run.files_checked);
            let mut diagnostics = checked.to_json_value();
            mapping::annotate(&mut diagnostics, &run.annotations);
            let mut envelope = json!({
                "ok": true,
                "command": command_name,
                "status": "complete",
                "filesChecked": run.files_checked,
                "diagnostics": diagnostics,
            });
            for (key, value) in run.members {
                envelope[key] = value;
            }
            write_success(&envelope, &checked, format, stdout)
        }
        Err(mapping::MappingFailure::Refused {
            diagnostics,
            files_checked,
            members,
            annotations,
        }) => refusal(
            diagnostics,
            files_checked,
            members,
            &annotations,
            stdout,
            stderr,
        ),
        Err(mapping::MappingFailure::Io { path, source }) => {
            let exit = OPERATIONAL_FAILURE_EXIT;
            let report = failure(
                command_name,
                exit,
                vec![json!({
                    "severity": "error",
                    "code": "adapterctl.io-failure",
                    "artifact": "filesystem",
                    "path": path,
                    "message": format!("the file could not be read or written: {source}"),
                    "suggestedAction": "Correct the path or permissions, then retry.",
                })],
            );
            write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(exit))
        }
    }
}

/// Run `project lock` and write its verdict: the rewritten pins, a refusal
/// carrying the reader's findings, or a failure naming the broken
/// environment.
fn project_command(
    args: project::ProjectArgs,
    format: OutputFormat,
    command_name: &'static str,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, ()> {
    let project::ProjectCommand::Lock(args) = args.command;
    let run = match project::run_lock(&args) {
        Ok(run) => run,
        Err(project::LockFailure::Io { path, source }) => {
            let exit = OPERATIONAL_FAILURE_EXIT;
            let report = failure(
                command_name,
                exit,
                vec![json!({
                    "severity": "error",
                    "code": "adapterctl.io-failure",
                    "artifact": "filesystem",
                    "path": path,
                    "message": format!("the file could not be read: {source}"),
                    "suggestedAction": "Correct the path or permissions, then retry.",
                })],
            );
            return write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(exit));
        }
    };
    let errors = refused(&run.diagnostics, false);
    let mut checked = Report::new(run.diagnostics);
    checked.set_files_checked(run.files_checked);
    if errors {
        let exit = DOMAIN_REFUSAL_EXIT;
        let envelope = json!({
            "ok": false,
            "command": command_name,
            "status": failure_status(exit),
            "diagnostics": checked.to_json_value(),
            "filesChecked": run.files_checked,
        });
        return write_configuration_report(
            &checked,
            command_name,
            format,
            envelope,
            stdout,
            stderr,
        )
        .map(|()| ExitCode::from(exit));
    }
    let envelope = json!({
        "ok": true,
        "command": command_name,
        "status": "complete",
        "project": run.project,
        "filesChecked": run.files_checked,
        "diagnostics": checked.to_json_value(),
        "profile": run.profile.as_str(),
        "pack": run.pack.as_str(),
        "inventory": run.inventory.as_str(),
    });
    write_success(&envelope, &checked, format, stdout)
}

/// Run `schemas` and write its verdict.
fn schemas_command(
    args: schemas::SchemasArgs,
    format: OutputFormat,
    command_name: &'static str,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, ()> {
    match schemas::run(&args) {
        Ok(mut report) => {
            report["ok"] = json!(true);
            report["status"] = json!("complete");
            let mut out = Vec::new();
            report::write(&report, &mut out).map_err(|_| ())?;
            if format == OutputFormat::Json {
                let _ = stdout.write_all(&out);
            } else {
                let _ = writeln!(stdout, "{}", human_lead(&report));
                if let Some(files) = report["files"].as_array() {
                    for file in files {
                        let _ = writeln!(stdout, "{}", file.as_str().unwrap_or_default());
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            let (exit, diagnostics) = schemas::failure(&error);
            let report = failure(command_name, exit, diagnostics);
            write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(exit))
        }
    }
}

/// Run `compile` and write its verdict.
fn compile_command(
    args: compile::CompileArgs,
    format: OutputFormat,
    command_name: &'static str,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, ()> {
    match compile::run(&args) {
        Ok(run) => {
            let mut report = json!({
                "command": command_name,
                "check": run.check,
                "project": run.project,
                "output": run.output,
                "operations": run.operations,
            });
            report["ok"] = json!(true);
            report["status"] = json!("complete");
            let mut out = Vec::new();
            report::write(&report, &mut out).map_err(|_| ())?;
            if format == OutputFormat::Json {
                let _ = stdout.write_all(&out);
            } else {
                let _ = writeln!(stdout, "{}", human_lead(&report));
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            let (exit, diagnostics) = compile::failure(&error);
            let report = failure(command_name, exit, diagnostics);
            write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(exit))
        }
    }
}

/// Run `fixtures replay` and write its verdict: the replayed counts, a
/// refusal carrying the findings, or a failure naming the broken
/// environment.
fn fixtures_command(
    args: fixtures::FixturesArgs,
    format: OutputFormat,
    command_name: &'static str,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, ()> {
    let fixtures::FixturesCommand::Replay(args) = args.command;
    match fixtures::run(&args) {
        Ok(run) => {
            let mut report = json!({
                "command": command_name,
                "project": run.project,
                "drive": "completed",
                "fixtures": run.fixtures,
                "entries": run.entries,
                "upstreamExchanges": run.exchanges,
                "writesSimulated": run.writes_simulated,
                "journalDurability": "not-run",
            });
            report["ok"] = json!(true);
            report["status"] = json!("complete");
            let mut out = Vec::new();
            report::write(&report, &mut out).map_err(|_| ())?;
            if format == OutputFormat::Json {
                let _ = stdout.write_all(&out);
            } else {
                let _ = writeln!(stdout, "{}", human_lead(&report));
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            let (exit, diagnostics) = fixtures::failure(&error);
            let report = failure(command_name, exit, diagnostics);
            write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(exit))
        }
    }
}

/// Run `verify --live` and write its verdict: the drove and waited
/// counts with the wait reasons, a refusal carrying the findings, or a
/// failure naming the broken environment or the step that stopped.
fn verify_command(
    args: verify::VerifyArgs,
    format: OutputFormat,
    command_name: &'static str,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<ExitCode, ()> {
    let declared = match check_posture(args.posture.as_deref(), false) {
        Ok(declared) => declared,
        Err((code, message, action)) => {
            return write_posture_usage(
                command_name,
                format,
                stdout,
                stderr,
                code,
                message,
                action,
            );
        }
    };
    match verify::run(&args, declared) {
        Ok(run) => {
            let mut checked = Report::new(run.warnings);
            checked.set_files_checked(run.files_checked);
            let mut report = json!({
                "command": command_name,
                "posture": posture_member(declared),
                "project": run.project,
                "runtime": run.runtime,
                "drove": run.drove,
                "waited": run.waited,
                "waits": run.waits,
                "filesChecked": run.files_checked,
                "diagnostics": checked.to_json_value(),
            });
            report["ok"] = json!(true);
            report["status"] = json!("complete");
            write_success(&report, &checked, format, stdout)
        }
        Err(verify::VerifyFailure::Io { path, source }) => {
            let exit = OPERATIONAL_FAILURE_EXIT;
            let mut report = failure(
                command_name,
                exit,
                vec![json!({
                    "severity": "error",
                    "code": "adapterctl.io-failure",
                    "artifact": "filesystem",
                    "path": path,
                    "message": format!("the file could not be read: {source}"),
                    "suggestedAction": "Correct the path or permissions, then retry.",
                })],
            );
            report["posture"] = posture_member(declared);
            write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(exit))
        }
        Err(verify::VerifyFailure::Refused {
            diagnostics,
            files_checked,
        }) => {
            let mut checked = Report::new(diagnostics);
            checked.set_files_checked(files_checked);
            let exit = DOMAIN_REFUSAL_EXIT;
            let envelope = json!({
                "ok": false,
                "command": command_name,
                "posture": posture_member(declared),
                "status": failure_status(exit),
                "diagnostics": checked.to_json_value(),
                "filesChecked": files_checked,
            });
            write_configuration_report(&checked, command_name, format, envelope, stdout, stderr)
                .map(|()| ExitCode::from(exit))
        }
        Err(verify::VerifyFailure::Stopped { exit, diagnostics }) => {
            let mut report = failure(command_name, exit, diagnostics);
            report["posture"] = posture_member(declared);
            write_failure(&report, format, stdout, stderr).map(|()| ExitCode::from(exit))
        }
    }
}

/// Print a configuration refusal unchanged: the CFG-DIAG-2 lines on stderr,
/// or, with `--format json`, the CFG-DIAG-1 diagnostics in the report
/// envelope on stdout.
fn write_configuration_report(
    report: &Report,
    command: &str,
    format: OutputFormat,
    envelope: Value,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<(), ()> {
    if format == OutputFormat::Json {
        report::write(&envelope, stdout).map_err(|_| ())?;
    } else {
        let _ = writeln!(stderr, "adapterctl {command} refused the input.");
        let _ = write!(stderr, "{}", report.render_human());
    }
    Ok(())
}

fn write_success(
    report: &Value,
    checked: &Report,
    format: OutputFormat,
    stdout: &mut dyn io::Write,
) -> Result<ExitCode, ()> {
    let result = match format {
        OutputFormat::Json => report::write(report, stdout),
        OutputFormat::Human => render_human(report, checked, stdout),
    };
    result.map(|()| ExitCode::SUCCESS).map_err(|_| ())
}

/// The human form of a completed command: the lead line, the report's own
/// members, and the reader's summary of the files it checked.
fn render_human(report: &Value, checked: &Report, stdout: &mut dyn io::Write) -> io::Result<()> {
    writeln!(stdout, "{}", human_lead(report))?;
    let command = report["command"].as_str().unwrap_or_default();
    // Members a command shows in its own form below, or only in JSON. A
    // `nextStep` is always the closing `Next:` line.
    let own: &[&str] = match command {
        "mapping check" => &["targetTitle", "targetTree"],
        "mapping generate" => &["modelDigest", "modelFileDigest", "scriptDigest", "existed"],
        "mapping preview" => &["accepted", "refused", "mismatched", "results"],
        _ => &[],
    };
    if let Some(fields) = report.as_object() {
        for (key, value) in fields {
            if matches!(
                key.as_str(),
                "ok" | "command"
                    | "status"
                    | "diagnostics"
                    | "apiVersion"
                    | "kind"
                    | "version"
                    | "filesChecked"
                    | "nextStep"
            ) || own.contains(&key.as_str())
                || value.is_null()
            {
                continue;
            }
            let rendered = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string());
            writeln!(stdout, "{key}: {rendered}")?;
        }
    }
    if command == "mapping preview" {
        write_preview_results(report, stdout)?;
    }
    if let Some(next) = report["nextStep"].as_str() {
        writeln!(stdout, "Next: {next}")?;
    }
    write!(stdout, "{}", checked.render_human())
}

/// One line per preview input: its outcome, the failure and field of a
/// refusal, and the expectation it was judged against.
fn write_preview_results(report: &Value, stdout: &mut dyn io::Write) -> io::Result<()> {
    for result in report["results"].as_array().into_iter().flatten() {
        let mut line = format!(
            "{}  {}",
            result["input"].as_str().unwrap_or_default(),
            result["outcome"].as_str().unwrap_or_default()
        );
        if let Some(failure) = result["failure"].as_str() {
            line.push_str(&format!("  {failure}"));
        }
        if let Some(field) = result["field"].as_str() {
            line.push_str(&format!(" {field}"));
        }
        if let Some(expected) = result["expected"]["outcome"].as_str() {
            line.push_str(&format!("  expected {expected}"));
            if let Some(field) = result["expected"]["field"].as_str() {
                line.push_str(&format!(" {field}"));
            }
        }
        writeln!(stdout, "{line}")?;
    }
    Ok(())
}

fn human_lead(report: &Value) -> String {
    match report["command"].as_str().unwrap_or("command") {
        "mapping check" => "Mapping check passed.".to_owned(),
        "mapping generate" if report["changed"] == json!(false) => {
            "The generated script is already current; nothing was written.".to_owned()
        }
        "mapping generate" => "Generated script written.".to_owned(),
        "mapping preview" => format!(
            "Preview ran offline: {} accepted, {} refused.",
            report["accepted"].as_u64().unwrap_or_default(),
            report["refused"].as_u64().unwrap_or_default()
        ),
        "job check" => "The job compiled offline; nothing ran.".to_owned(),
        "check" => "Authoring check passed.".to_owned(),
        "schemas" if report["check"] == json!(true) => "Schema drift check passed.".to_owned(),
        "schemas" => "Generated schemas written; nothing drifted.".to_owned(),
        "compile" if report["check"] == json!(true) => "Compile drift check passed.".to_owned(),
        "compile" => "Compiled contract written.".to_owned(),
        "fixtures replay" => {
            let count = |member: &str| report[member].as_u64().unwrap_or_default();
            format!(
                "Fixture replay completed through the runtime engine; upstream sends were intercepted offline.\n\
                 Fixture files: {}; entries replayed: {}; upstream exchanges: {}; simulated writes: {}.",
                count("fixtures"),
                count("entries"),
                count("upstreamExchanges"),
                count("writesSimulated"),
            )
        }
        "verify" => match report["drove"].as_u64().unwrap_or_default() {
            0 => {
                "Live verify drove no upstream send; every binding waits for the engine data path."
                    .to_owned()
            }
            1 => "Live verify drove 1 upstream send within its declared range.".to_owned(),
            drove => {
                format!("Live verify drove {drove} upstream sends within their declared range.")
            }
        },
        other => format!("{other} completed."),
    }
}

fn write_failure(
    report: &Value,
    format: OutputFormat,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> Result<(), ()> {
    if format == OutputFormat::Json {
        return report::write(report, stdout).map_err(|_| ());
    }
    if matches!(
        report["command"].as_str(),
        Some("check") | Some("compile") | Some("project lock") | Some("job lock")
    ) {
        let command = report["command"].as_str().unwrap_or_default();
        let _ = writeln!(stderr, "adapterctl {command} refused the input.");
    }
    if let Some(diagnostics) = report["diagnostics"].as_array() {
        for finding in diagnostics {
            let _ = writeln!(
                stderr,
                "{}[{}] {}: {}",
                finding["severity"].as_str().unwrap_or("error"),
                finding["code"].as_str().unwrap_or("adapterctl.refused"),
                finding["path"].as_str().unwrap_or("command"),
                finding["message"].as_str().unwrap_or("command refused"),
            );
            if let Some(action) = finding["suggestedAction"].as_str() {
                let _ = writeln!(stderr, "  next: {action}");
            }
        }
    }
    Ok(())
}

/// The exit for a report that could not be written to standard output.
fn output_failed(stderr: &mut dyn io::Write) -> ExitCode {
    let _ = writeln!(stderr, "adapterctl: output could not be written");
    ExitCode::from(OPERATIONAL_FAILURE_EXIT)
}

/// Command tree available to command-reference tooling.
#[must_use]
pub fn command() -> clap::Command {
    Cli::command()
}

#[cfg(test)]
mod tests {
    use super::{command, main_entry, main_entry_from, refused, report, Cli, Command};
    use clap::Parser;
    use registry_platform_yaml::Diagnostic;
    use serde_json::Value;
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::process::{Command as ProcessCommand, ExitCode};

    #[test]
    fn deny_warnings_refuses_a_warning_only_when_asked() {
        let warning = Diagnostic::warning(
            "config.deprecated-api-version",
            "/apiVersion",
            "the apiVersion is deprecated",
            "Write the current apiVersion.",
        );
        assert!(!refused(&[], true));
        assert!(!refused(std::slice::from_ref(&warning), false));
        assert!(refused(std::slice::from_ref(&warning), true));
        let error = Diagnostic::error(
            "config.unknown-key",
            "/stray",
            "the key is not part of the format",
            "Remove the key.",
        );
        assert!(refused(&[warning, error], false));
    }

    #[test]
    fn check_and_verify_parsers_accept_runtime_config_and_refuse_retired_flags() {
        let checked = Cli::try_parse_from([
            "adapterctl",
            "check",
            "project.yaml",
            "--runtime-config",
            "runtime.yaml",
            "--environment",
        ])
        .expect("check parses --runtime-config with --environment");
        let Command::Check(check_args) = checked.command else {
            panic!("expected check command");
        };
        assert_eq!(check_args.runtime, Some(PathBuf::from("runtime.yaml")));
        assert!(check_args.environment);

        let verified = Cli::try_parse_from([
            "adapterctl",
            "verify",
            "--live",
            "project.yaml",
            "--runtime-config",
            "runtime.yaml",
        ])
        .expect("verify --live parses --runtime-config");
        let Command::Verify(verify_args) = verified.command else {
            panic!("expected verify command");
        };
        assert_eq!(verify_args.runtime, PathBuf::from("runtime.yaml"));
        assert!(verify_args.live);

        for (argv, kind, message) in [
            (
                &[
                    "adapterctl",
                    "check",
                    "project.yaml",
                    "--runtime",
                    "runtime.yaml",
                ][..],
                clap::error::ErrorKind::UnknownArgument,
                "unexpected argument --runtime",
            ),
            (
                &["adapterctl", "check", "project.yaml", "--environment"][..],
                clap::error::ErrorKind::MissingRequiredArgument,
                "missing required argument --runtime-config",
            ),
            (
                &[
                    "adapterctl",
                    "verify",
                    "--live",
                    "project.yaml",
                    "--runtime",
                    "runtime.yaml",
                ][..],
                clap::error::ErrorKind::UnknownArgument,
                "unexpected argument --runtime",
            ),
            (
                &["adapterctl", "verify", "--live", "project.yaml"][..],
                clap::error::ErrorKind::MissingRequiredArgument,
                "missing required argument --runtime-config",
            ),
        ] {
            let err = Cli::try_parse_from(argv).expect_err("invalid or retired flags must refuse");
            assert_eq!(err.kind(), kind);
            assert_usage(&err, argv, message);
        }

        let root = command();
        let job_check = root
            .find_subcommand("job")
            .expect("job subcommand")
            .find_subcommand("check")
            .expect("job check subcommand");
        for subcommand in [
            root.find_subcommand("check").expect("check subcommand"),
            job_check,
            root.find_subcommand("verify").expect("verify subcommand"),
        ] {
            for arg in subcommand.get_arguments() {
                assert_ne!(arg.get_long(), Some("runtime"));
                assert_ne!(arg.get_long(), Some("project"));
                assert!(!arg
                    .get_all_aliases()
                    .into_iter()
                    .flatten()
                    .any(|alias| alias == "runtime" || alias == "project"));
            }
        }
    }

    #[test]
    fn version_is_plain_text_in_both_modes_and_usage_json_carries_version() {
        let expected_version = format!(
            "adapterctl {}\n",
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        for argv in [
            &["adapterctl", "--version"][..],
            &["adapterctl", "--format", "json", "--version"][..],
            &["adapterctl", "--format=json", "--version"][..],
        ] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let exit = main_entry_from(argv, &mut stdout, &mut stderr);
            assert_eq!(exit, ExitCode::SUCCESS);
            assert!(stderr.is_empty());
            assert_eq!(String::from_utf8(stdout).unwrap(), expected_version);
        }

        let sentinel = "sentinel-usage-7f3a9c";
        let missing = format!("/nonexistent/{sentinel}.yaml");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(
            [
                "adapterctl",
                "--format=json",
                "check",
                "project.yaml",
                "--runtime",
                &missing,
            ],
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(exit, ExitCode::from(2));
        assert!(stderr.is_empty());
        let text = String::from_utf8(stdout).unwrap();
        assert!(!text.contains(sentinel));
        let report: Value = serde_json::from_str(&text).unwrap();
        let keys = text
            .lines()
            .filter_map(|line| line.strip_prefix("  \""))
            .filter_map(|line| line.split_once('"').map(|(key, _)| key))
            .take(6)
            .collect::<Vec<_>>();
        assert_eq!(
            keys,
            ["ok", "command", "status", "apiVersion", "kind", "version"]
        );
        assert_eq!(
            report["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert_eq!(report["status"], "usage-error");
        assert!(
            report["diagnostics"][0]["message"]
                .as_str()
                .is_some_and(|message| message.starts_with("unexpected argument --runtime")),
            "{report}"
        );
    }

    /// The usage-error text opens with `message`, before the usage clap renders.
    pub(crate) fn assert_usage(error: &clap::Error, argv: &[&str], message: &str) {
        let arguments = argv
            .iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        let text = registry_cli_report::usage_message(error, &command(), &arguments);
        assert!(text.starts_with(message), "{text}");
        assert!(text.contains("\n\nUsage: "), "{text}");
    }

    #[test]
    fn cfg_cli_4_help_explains_no_status_checks_and_readiness() {
        assert!(
            command().find_subcommand("status").is_none(),
            "adapterctl must not expose a status subcommand"
        );

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = main_entry_from(["adapterctl", "--help"], &mut stdout, &mut stderr);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(stderr.is_empty());
        let help = String::from_utf8(stdout).unwrap();

        for needle in [
            "no activation ledger",
            "no `status` subcommand",
            "adapterctl check <PROJECT> --runtime-config <FILE>",
            "adapterctl job check <PACK> <JOB> --runtime-config <FILE>",
            "paired `--profile <FILE>` and `--project-file <FILE>`",
            "/ready",
            "adapter serve",
            "adapter-job pass --loop",
            "job-hook",
            "hookIngress",
            "interval-only loops open no `/ready` listener",
        ] {
            assert!(
                help.contains(needle),
                "expected `{needle}` in adapterctl --help:\n{help}"
            );
        }
        assert!(
            !help.contains("payments check <FILE>"),
            "adapterctl --help must not suggest unqualified payments check without --provider-pack:\n{help}"
        );
    }

    fn run_test_child(
        test_name: &str,
        child_env: &str,
        extra_args: &[&str],
    ) -> (Option<i32>, String, String) {
        let output = ProcessCommand::new(std::env::current_exe().expect("test binary path"))
            .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
            .args(extra_args)
            .env(child_env, "1")
            .env("RUST_BACKTRACE", "1")
            .output()
            .expect("spawn isolated test child");
        (
            output.status.code(),
            String::from_utf8(output.stdout).expect("child stdout UTF-8"),
            String::from_utf8(output.stderr).expect("child stderr UTF-8"),
        )
    }

    #[test]
    fn main_entry_installs_value_free_panic_hook() {
        const CHILD_ENV: &str = "ADAPTERCTL_TEST_PANIC_HOOK_CHILD";
        const BOUNDARY: &str = "---adapterctl-panic-hook-boundary---";
        const PANIC_SENTINEL: &str = "adapterctl-private-panic-sentinel-9e4b2c";

        if std::env::var_os(CHILD_ENV).is_some() {
            assert_eq!(main_entry(), ExitCode::from(report::USAGE_EXIT));
            writeln!(std::io::stdout().lock(), "{BOUNDARY}").expect("write stdout boundary");
            std::io::stdout().flush().expect("flush stdout boundary");
            writeln!(std::io::stderr().lock(), "{BOUNDARY}").expect("write stderr boundary");
            std::io::stderr().flush().expect("flush stderr boundary");
            panic!("{PANIC_SENTINEL}");
        }

        let boundary_line = format!("{BOUNDARY}\n");
        for (label, extra_args, expect_json) in [
            ("human", &[][..], false),
            ("json equals", &["--skip", "--format=json"][..], true),
            ("json separate", &["--skip", "--format", "json"][..], true),
        ] {
            let (code, stdout, stderr) = run_test_child(
                "tests::main_entry_installs_value_free_panic_hook",
                CHILD_ENV,
                extra_args,
            );
            assert_eq!(code, Some(3), "{label}");
            assert!(!stdout.contains(PANIC_SENTINEL), "{label}");
            assert!(!stderr.contains(PANIC_SENTINEL), "{label}");

            let (_, stdout_after) = stdout
                .split_once(&boundary_line)
                .unwrap_or_else(|| panic!("{label}: missing stdout boundary"));
            let (_, stderr_after) = stderr
                .split_once(&boundary_line)
                .unwrap_or_else(|| panic!("{label}: missing stderr boundary"));

            for forbidden in ["lib.rs", "panicked at", "stack backtrace"] {
                assert!(!stdout_after.contains(forbidden), "{label}: {forbidden}");
                assert!(!stderr_after.contains(forbidden), "{label}: {forbidden}");
            }

            if expect_json {
                assert!(stderr_after.is_empty(), "{label}");
                let parsed: Value = serde_json::from_str(stdout_after)
                    .unwrap_or_else(|err| panic!("{label}: invalid JSON: {err}"));
                assert_eq!(parsed["ok"], false, "{label}");
                assert_eq!(parsed["command"], "internal", "{label}");
                assert_eq!(parsed["status"], "operational-failure", "{label}");
                assert_eq!(
                    parsed["apiVersion"],
                    report::ADAPTER_CTL_REPORT_API_VERSION,
                    "{label}"
                );
                assert_eq!(parsed["kind"], report::ADAPTER_CTL_REPORT_KIND, "{label}");
                assert_eq!(
                    parsed["version"],
                    registry_platform_buildinfo::DISPLAY_VERSION,
                    "{label}"
                );
                assert_eq!(
                    parsed["diagnostics"][0]["code"], "adapterctl.internal-error",
                    "{label}"
                );
            } else {
                assert!(stdout_after.is_empty(), "{label}");
                assert!(
                    stderr_after.contains("error[adapterctl.internal-error]"),
                    "{label}"
                );
                assert!(stderr_after.contains("next:"), "{label}");
            }
        }
    }

    #[test]
    fn main_entry_from_does_not_install_a_global_panic_hook() {
        const CHILD_ENV: &str = "ADAPTERCTL_TEST_MAIN_ENTRY_FROM_CHILD";
        const CHILD_RAN: &str = "---adapterctl-main-entry-from-ran---";

        if std::env::var_os(CHILD_ENV).is_some() {
            let caller_hook_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = std::sync::Arc::clone(&caller_hook_ran);
            std::panic::set_hook(Box::new(move |_| {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }));
            for argv in [
                &["adapterctl", "--version"][..],
                &["adapterctl", "--format=json", "--version"][..],
            ] {
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                assert_eq!(
                    main_entry_from(argv, &mut stdout, &mut stderr),
                    ExitCode::SUCCESS
                );
            }
            assert!(std::panic::catch_unwind(|| panic!("library-caller-panic")).is_err());
            assert!(caller_hook_ran.load(std::sync::atomic::Ordering::SeqCst));
            writeln!(std::io::stdout().lock(), "{CHILD_RAN}").expect("write child marker");
            return;
        }

        let (code, stdout, stderr) = run_test_child(
            "tests::main_entry_from_does_not_install_a_global_panic_hook",
            CHILD_ENV,
            &[],
        );
        assert_eq!(code, Some(0));
        assert!(stdout.contains(CHILD_RAN));
        assert!(stderr.is_empty());
    }
}
