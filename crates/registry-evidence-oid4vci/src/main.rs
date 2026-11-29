//! The `evidence-oid4vci` binary.
//!
//! Four subcommands. `check` validates a deployment offline, without opening a
//! socket or reading secret material, `inspect` prints its derived metadata,
//! `openapi` renders the public contract, and `serve` runs the delivery service
//! until it is terminated.

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use clap::Parser;
use registry_evidence_oid4vci::{
    cli::{Cli, Command, GenerateCommand, OutputFormat},
    config::{check_file, DeliveryConfig},
    service::{inspect as inspect_service, serve, DeliveryService},
};
use registry_platform_config::identity_authoring::{
    finish as finish_facts, inbound_facts, write_facts, FactsError,
};
use registry_platform_config::{declared, DeclaredPosture, Posture, PostureSource};
use registry_platform_yaml::{Diagnostic, Report};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let posture = match &cli.command {
        Command::Check { posture, .. }
        | Command::Serve { posture, .. }
        | Command::Inspect { posture, .. }
        | Command::Generate {
            command: GenerateCommand::IdentityFacts { posture, .. },
        } => posture.as_deref(),
        Command::Openapi { .. } => None,
    };
    let resolved = match declared(posture) {
        Ok(resolved) => resolved,
        Err(error) => {
            eprintln!(
                "{}: {} {}",
                error.code(),
                error.message(),
                error.suggested_action()
            );
            return ExitCode::from(2);
        }
    };
    let declared = if matches!(cli.command, Command::Openapi { .. }) {
        DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Default,
        }
    } else {
        resolved
    };
    if let Command::Check {
        config,
        format,
        deny_warnings,
        environment,
        ..
    } = &cli.command
    {
        return check(config, *format, *deny_warnings, *environment, declared).unwrap_or_else(
            |_| {
                use std::io::Write as _;
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "evidence-oid4vci: the check report could not be written"
                );
                ExitCode::from(3)
            },
        );
    }

    if let Command::Generate {
        command:
            GenerateCommand::IdentityFacts {
                config,
                output,
                issuer,
                ..
            },
    } = &cli.command
    {
        let absolute = match absolute_lexical(config) {
            Ok(path) => path,
            Err(_) => {
                eprintln!("the configuration path cannot be resolved");
                return ExitCode::from(3);
            }
        };
        let config = match DeliveryConfig::load(&absolute, declared) {
            Ok(config) => config,
            Err(error)
                if error.diagnostics().iter().any(|diagnostic| {
                    diagnostic.code == "evidence.posture.unrestricted-offer-gate"
                        && diagnostic.path == "/offers/requiredScopes"
                }) =>
            {
                return finish_facts(Err(unstated_offer_scopes()))
            }
            Err(error) => {
                eprint!(
                    "{}",
                    Report::new(as_given(error.diagnostics().to_vec(), &absolute, config))
                        .render_human()
                );
                return if error.is_unavailable() {
                    ExitCode::from(3)
                } else {
                    ExitCode::FAILURE
                };
            }
        };
        let result = inbound_facts(
            "oid4vci",
            "offers",
            &config.offers.issuers,
            issuer.as_deref(),
            config.offers.required_scopes.items().to_vec(),
            false,
        )
        .and_then(|facts| {
            if config.offers.required_scopes.items().is_empty() {
                return Err(
                    registry_platform_config::identity_authoring::FactsError::Unstatable(
                        "offers.requiredScopes must name at least one concrete scope",
                    ),
                );
            }
            if config.offers.claims != registry_platform_oidc::ClaimNames::default() {
                return Err(FactsError::Unstatable(
                    "offers.claims must use the default claim names",
                ));
            }
            write_facts(output, &facts)
        });
        return finish_facts(result);
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    match run(cli, declared) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            // Startup failures name the failing stage, never the key material
            // or the file contents that produced them.
            tracing::error!(target: "registry_evidence_oid4vci", "{message}");
            ExitCode::FAILURE
        }
    }
}

fn unstated_offer_scopes() -> FactsError {
    FactsError::Unstatable("offers.requiredScopes must name at least one concrete scope")
}

fn run(cli: Cli, declared: DeclaredPosture) -> Result<(), String> {
    match cli.command {
        Command::Check {
            config,
            format,
            deny_warnings,
            environment,
            ..
        } => {
            if check(&config, format, deny_warnings, environment, declared)
                .map_err(|_| "the check report could not be written".to_owned())?
                == ExitCode::SUCCESS
            {
                Ok(())
            } else {
                Err("the configuration check did not pass".to_owned())
            }
        }
        Command::Generate { .. } => unreachable!("authoring returns before runtime startup"),
        Command::Inspect { config, .. } => {
            let config = load_config(&config, declared)?;
            let runtime = runtime()?;
            let document = runtime
                .block_on(inspect_service(&config))
                .map_err(|error| format!("the service metadata is unavailable: {error}"))?;
            let rendered = serde_json::to_string_pretty(&document)
                .map_err(|_| "the service metadata could not be rendered".to_owned())?;
            println!("{rendered}");
            Ok(())
        }
        Command::Openapi { output } => {
            let mut rendered = serde_json::to_string_pretty(
                &registry_evidence_oid4vci::contracts::openapi_document(),
            )
            .map_err(|_| "the OpenAPI contract could not be rendered".to_owned())?;
            rendered.push('\n');
            if let Some(output) = output {
                std::fs::write(output, rendered).map_err(|error| {
                    format!("the OpenAPI contract could not be written: {error}")
                })?;
            } else {
                print!("{rendered}");
            }
            Ok(())
        }
        Command::Serve { config, .. } => {
            let config = load_config(&config, declared)?;
            config.posture.log_startup();
            let runtime = runtime()?;
            runtime.block_on(async move {
                // Installed before anything is served, so a failure to install
                // a handler refuses startup.
                let shutdown = stop_signal(registry_platform_httpsec::shutdown_signal)?;
                let service = Arc::new(
                    DeliveryService::load(config)
                        .await
                        .map_err(|error| format!("the service could not start: {error}"))?,
                );
                serve(service, shutdown)
                    .await
                    .map_err(|error| format!("the listener failed: {error}"))
            })
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("the async runtime could not start: {error}"))
}

/// Load the runtime file as `serve` and `inspect` read it.
///
/// A refusal prints the same position-first lines `check` prints to standard
/// error before the startup failure is logged, and a warning the file carries
/// is printed the same way without stopping startup.
fn load_config(path: &Path, declared: DeclaredPosture) -> Result<DeliveryConfig, String> {
    let absolute = absolute_lexical(path)
        .map_err(|_| "the configuration path cannot be resolved".to_owned())?;
    match DeliveryConfig::load_reporting(&absolute, declared) {
        Ok((config, warnings)) => {
            if !warnings.is_empty() {
                eprint!(
                    "{}",
                    Report::new(as_given(warnings, &absolute, path)).render_human()
                );
            }
            Ok(config)
        }
        Err(error) => {
            eprint!(
                "{}",
                Report::new(as_given(error.diagnostics().to_vec(), &absolute, path)).render_human()
            );
            Err(format!("the configuration could not be loaded: {error}"))
        }
    }
}

/// The envelope of the JSON report, shared with the `evidence` binary.
const CHECK_REPORT_API_VERSION: &str = "id.registrystack.org/formats/evidence/ctl-report/v1alpha1";
const CHECK_REPORT_KIND: &str = "EvidenceCtlReport";

/// Check the runtime file at `path` offline (CFG-CHECK-1) and report it.
///
/// Exits 0 when the file passes, 1 when it breaks a rule or, under
/// `deny_warnings`, carries a warning, and 3 when it cannot be read. clap
/// exits 2 for an invalid command line before this runs.
fn check(
    path: &Path,
    format: OutputFormat,
    deny_warnings: bool,
    environment: bool,
    declared: DeclaredPosture,
) -> std::io::Result<ExitCode> {
    use std::io::Write as _;
    let file = path.to_string_lossy();
    let (diagnostics, unavailable, explicit_settings) = match absolute_lexical(path) {
        Ok(absolute) => {
            let check = check_file(&absolute, environment, declared);
            (
                as_given(check.diagnostics, &absolute, path),
                check.unavailable,
                check
                    .explicit_settings
                    .iter()
                    .map(|setting| {
                        registry_cli_report::ExplicitSettingLine::from_found(setting, Some(&file))
                    })
                    .collect(),
            )
        }
        Err(_) => (
            vec![Diagnostic::error(
                "evidence.oid4vci.config-path",
                "",
                "the configuration path cannot be resolved against the working directory",
                "Pass an absolute path, or run the command from a directory that exists.",
            )],
            true,
            Vec::new(),
        ),
    };
    let mut report = Report::new(diagnostics);
    report.set_files_checked(usize::from(!unavailable));
    let (status, code) = if unavailable {
        ("operational-failure", 3)
    } else if report.has_errors()
        || (deny_warnings
            && report.diagnostics().iter().any(|diagnostic| {
                diagnostic.severity == registry_platform_yaml::Severity::Warning
                    && diagnostic.accepted_reason.is_none()
                    && !diagnostic.code.starts_with("platform.posture.")
                    && !diagnostic.code.starts_with("evidence.posture.")
            }))
    {
        ("domain-refusal", 1)
    } else {
        ("complete", 0)
    };
    match format {
        OutputFormat::Human => {
            let mut output = std::io::stderr().lock();
            for found in &explicit_settings {
                writeln!(
                    output,
                    "Explicit production setting {} at {}. {}.",
                    found.code,
                    found.pointer.as_deref().unwrap_or_default(),
                    found.summary
                )?;
            }
            write!(output, "{}", report.render_human())?;
        }
        OutputFormat::Json => {
            let document = serde_json::json!({
                "ok": code == 0,
                "command": "check",
                "status": status,
                "apiVersion": CHECK_REPORT_API_VERSION,
                "kind": CHECK_REPORT_KIND,
                "filesChecked": usize::from(!unavailable),
                "diagnostics": report.to_json_value(),
            });
            let rendered = registry_cli_report::Report::new(
                &document,
                registry_platform_buildinfo::DISPLAY_VERSION,
            )
            .map_err(std::io::Error::other)?
            .with_posture(declared);
            let rendered = if unavailable {
                rendered
            } else {
                rendered.explicit_settings(explicit_settings)
            };
            let mut output = std::io::stdout().lock();
            serde_json::to_writer(&mut output, &rendered)?;
            writeln!(output)?;
            output.flush()?;
        }
    }
    Ok(ExitCode::from(code))
}

/// `path` made absolute against the working directory, with `.` and `..`
/// resolved by name, as the runtime loader requires.
fn absolute_lexical(path: &Path) -> std::io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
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

/// `diagnostics` naming the file as the operator wrote its path rather than
/// as the loader was given it.
fn as_given(mut diagnostics: Vec<Diagnostic>, absolute: &Path, given: &Path) -> Vec<Diagnostic> {
    let absolute = absolute.display().to_string();
    let given = given.display().to_string();
    for diagnostic in &mut diagnostics {
        if let Some(source) = diagnostic.source.as_mut() {
            if source.file == absolute {
                source.file.clone_from(&given);
            }
        }
    }
    diagnostics
}

/// Install the stop signal handlers, or refuse startup.
///
/// A handler that cannot be installed leaves a service that no signal can
/// drain, so the failure is a startup error. `install` is
/// [`registry_platform_httpsec::shutdown_signal`] in production.
fn stop_signal<S>(install: impl FnOnce() -> std::io::Result<S>) -> Result<S, String> {
    install().map_err(|error| {
        format!("the stop signal handlers could not be installed, so the service did not start: {error}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_signal_that_cannot_be_installed_refuses_startup() {
        let error = stop_signal(|| {
            Err::<(), _>(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "install refused",
            ))
        })
        .expect_err("an install failure is a startup error");

        assert_eq!(
            error,
            "the stop signal handlers could not be installed, so the service did not start: install refused"
        );
    }

    #[test]
    fn an_installed_stop_signal_is_handed_to_the_listener() {
        assert_eq!(stop_signal(|| Ok(7_u8)).expect("the install succeeds"), 7);
    }

    #[test]
    fn an_openapi_write_failure_keeps_the_operating_system_cause() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let missing_parent = directory.path().join("missing").join("contract.json");
        let error = run(
            Cli {
                command: Command::Openapi {
                    output: Some(missing_parent),
                },
            },
            DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Default,
            },
        )
        .expect_err("writing below a missing directory fails");

        assert!(
            error.starts_with("the OpenAPI contract could not be written: "),
            "error: {error}"
        );
        assert_ne!(error, "the OpenAPI contract could not be written");
    }
}
