// SPDX-License-Identifier: Apache-2.0
use clap::{CommandFactory, Parser};
use registry_mcp::{
    cli::{Cli, Command, Format, GenerateCommand},
    config::RuntimeConfig,
    runtime,
};
use registry_platform_audit::AUDIT_WRITER_LOG_TARGET;
use std::process::ExitCode;
use tracing::Level;
use tracing_subscriber::filter::Targets;

fn operational_targets(level: Level) -> Targets {
    Targets::new()
        .with_target("registry_mcp", level)
        .with_target("registry_mcp_edge", level)
        .with_target("registry_platform_config::posture", Level::INFO)
        .with_target("registry_breg_mcp", level)
        .with_target(AUDIT_WRITER_LOG_TARGET, tracing::Level::WARN)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    // Clap propagates global arguments from nested commands, but requires
    // global arguments to be optional in its parser.
    let Some(runtime_config) = cli.runtime_config else {
        Cli::command()
            .error(
                clap::error::ErrorKind::MissingRequiredArgument,
                "--runtime-config <FILE> is required",
            )
            .exit();
    };
    let flag = cli.posture.as_deref();
    let production = matches!(&cli.command, Command::Check(arguments) if arguments.production);
    let usage_error = |code: &str, message: &str, action: &str| {
        if matches!(&cli.command, Command::Check(arguments) if matches!(arguments.format, Format::Json))
        {
            println!(
                "{}",
                serde_json::json!({
                    "apiVersion": "id.registrystack.org/formats/platform/mcp-ctl-report/v1alpha1",
                    "kind": "PlatformMcpCtlReport",
                    "version": env!("CARGO_PKG_VERSION"),
                    "command": "check",
                    "status": "usage-error",
                    "ok": false,
                    "filesChecked": 0,
                    "errors": 1,
                    "warnings": 0,
                    "diagnostics": [{"severity": "error", "code": code, "path": "", "message": message, "suggestedAction": action}],
                })
            );
        } else {
            eprintln!("{code}: {message}. {action}");
        }
        ExitCode::from(2)
    };
    if registry_platform_config::has_repeated_posture_flag() {
        return usage_error(
            "platform.posture.conflict",
            "--posture was declared more than once",
            "Declare --posture only once.",
        );
    }
    if production && flag == Some("development") {
        return usage_error(
            "platform.posture.conflict",
            "--production and --posture development contradict each other",
            "Use one of them.",
        );
    }
    let flag = if production {
        flag.or(Some("production"))
    } else {
        flag
    };
    let declared = match registry_platform_config::declared(flag) {
        Ok(declared) => declared,
        Err(error) => return usage_error(error.code(), error.message(), error.suggested_action()),
    };

    if let Command::Generate {
        command: GenerateCommand::IdentityFacts { output, issuer },
    } = &cli.command
    {
        let Some(absolute) = registry_breg_mcp::check::absolute_runtime_path(&runtime_config)
        else {
            eprintln!("the configuration path cannot be resolved");
            return ExitCode::from(3);
        };
        let loaded = match RuntimeConfig::load_reporting(&absolute, &runtime_config, declared) {
            Ok(loaded) => loaded,
            Err(error) => {
                eprintln!("{}", error.message);
                return if error.unavailable {
                    ExitCode::from(3)
                } else {
                    ExitCode::FAILURE
                };
            }
        };
        let result = loaded
            .config
            .resource_server
            .identity_facts("mcp", issuer.as_deref())
            .and_then(|facts| {
                registry_platform_config::identity_authoring::write_facts(output, &facts)
            });
        return registry_platform_config::identity_authoring::finish(result);
    }

    if let Command::Check(arguments) = cli.command {
        let given = &runtime_config;
        let (report, unavailable, settings) =
            match registry_breg_mcp::check::absolute_runtime_path(given) {
                Some(path) => {
                    let (mut report, unavailable, settings) =
                        RuntimeConfig::check_with_settings(&path, arguments.environment, declared);
                    registry_breg_mcp::check::restore_diagnostic_path(
                        report.diagnostics_mut(),
                        &path,
                        given,
                    );
                    (report, unavailable, settings)
                }
                None => {
                    use registry_platform_yaml::{Diagnostic, Report, Source};
                    let mut diagnostic = Diagnostic::error(
                        "platform.runtime-config.unavailable",
                        "",
                        "the runtime file path could not be made absolute",
                        "Name the runtime file by an absolute path, then run the check again.",
                    );
                    diagnostic.source = Some(Source {
                        file: given.display().to_string(),
                        line: None,
                        column: None,
                    });
                    (Report::new(vec![diagnostic]), true, Vec::new())
                }
            };
        // Each explicit production setting the file states, as every check
        // reports it: a fact for review, not a diagnostic.
        let file = given.display().to_string();
        let explicit: Vec<_> = settings
            .iter()
            .map(|found| {
                registry_platform_config::ExplicitSettingLine::from_found(found, Some(&file))
            })
            .collect();
        let failed = unavailable
            || report.has_errors()
            || (arguments.deny_warnings
                && registry_platform_config::has_denied_warnings(report.diagnostics()));
        match arguments.format {
            Format::Human if failed => {
                let headline = if unavailable {
                    "registry-mcp check could not read all of its input."
                } else {
                    "registry-mcp check refused the input."
                };
                eprintln!("{headline}\n{}", report.render_human());
            }
            Format::Human => {
                for found in &settings {
                    eprintln!("{}", found.notice());
                }
                print!("{}", report.render_human());
            }
            Format::Json => match serde_json::to_string_pretty(
                &serde_json::json!({"ok":!failed,"command":"check","status":if unavailable {"operational-failure"} else if failed {"domain-refusal"} else {"complete"},"apiVersion":"id.registrystack.org/formats/platform/mcp-ctl-report/v1alpha1","kind":"PlatformMcpCtlReport","version":env!("CARGO_PKG_VERSION"),"filesChecked":1,"errors":report.error_count(),"warnings":report.warning_count(),"diagnostics":report.to_json_value(),"posture":{"value":declared.posture.as_str(),"source":declared.source.as_str()},"explicitProductionSettings":explicit}),
            ) {
                Ok(json) => println!("{json}"),
                Err(_) => {
                    eprintln!("registry-mcp: configuration report could not be encoded");
                    return ExitCode::from(3);
                }
            },
        }
        return if unavailable {
            ExitCode::from(3)
        } else if failed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }
    let loaded = match RuntimeConfig::load_with_posture(&runtime_config, declared) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    // Restrict logging to the gateway's operational namespace.
    use tracing_subscriber::{fmt::writer::MakeWriterExt, prelude::*};
    let config = &loaded.config;
    let level = match config.log_level {
        registry_mcp_edge::config::LogLevel::Error => Level::ERROR,
        registry_mcp_edge::config::LogLevel::Warn => Level::WARN,
        registry_mcp_edge::config::LogLevel::Info => Level::INFO,
    };
    tracing_subscriber::registry()
        .with(operational_targets(level))
        .with(
            tracing_subscriber::fmt::layer().json().with_writer(
                std::io::stderr
                    .with_filter(|meta| meta.target() == AUDIT_WRITER_LOG_TARGET)
                    .or_else(std::io::stdout),
            ),
        )
        .init();
    loaded.posture.log_startup();
    let shutdown = match shutdown_after(registry_platform_httpsec::shutdown_signal) {
        Ok(shutdown) => shutdown,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime::serve(&loaded, shutdown).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// Installs the stop-signal handlers before the gateway starts serving. An
/// install failure refuses startup, so the process is never left with no way
/// to be stopped by a signal.
fn shutdown_after<I, S>(
    install: I,
) -> Result<impl std::future::Future<Output = ()> + Send + 'static, String>
where
    I: FnOnce() -> std::io::Result<S>,
    S: std::future::Future<Output = ()> + Send + 'static,
{
    let signal =
        install().map_err(|error| format!("the stop signals cannot be observed: {error}"))?;
    Ok(async move {
        signal.await;
        tracing::info!("shutting down");
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_httputil::FetchUrlPolicy;
    use registry_platform_oidc::IssuerNetworkPolicy;

    #[test]
    fn a_stop_signal_install_failure_refuses_startup() {
        let error = shutdown_after(|| -> std::io::Result<std::future::Pending<()>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "install refused",
            ))
        })
        .err()
        .expect("an install failure is an error, never a silent wait");
        assert!(error.contains("stop signals cannot be observed"), "{error}");
        assert!(error.contains("install refused"), "{error}");
    }

    #[tokio::test]
    async fn the_shutdown_future_resolves_when_the_signal_fires() {
        let shutdown = shutdown_after(|| Ok(std::future::ready(()))).expect("installs");
        tokio::time::timeout(std::time::Duration::from_secs(5), shutdown)
            .await
            .expect("a fired signal resolves the shutdown future");
    }

    #[test]
    fn operational_logs_include_the_runtime_edge_and_breg_provider_only() {
        let targets = operational_targets(tracing::Level::INFO);
        assert!(targets.would_enable("registry_mcp", &tracing::Level::INFO));
        assert!(targets.would_enable("registry_mcp_edge::core", &tracing::Level::INFO));
        assert!(targets.would_enable("registry_breg_mcp::client", &tracing::Level::INFO));
        assert!(!targets.would_enable("registry_mcp", &tracing::Level::DEBUG));
        assert!(!targets.would_enable("reqwest", &tracing::Level::ERROR));
    }

    #[test]
    fn declared_jwks_fetch_policy_keeps_operator_declared_private_endpoints_bounded() {
        let production = IssuerNetworkPolicy::new("https://issuer.example.test", false)
            .expect("production issuer");
        assert_eq!(
            production.declared_jwks_fetch_policy(),
            FetchUrlPolicy {
                allowed_schemes: vec!["http".to_owned(), "https".to_owned()],
                allow_localhost: true,
                allow_http_private_network: false,
                allow_http_non_loopback: false,
                deny_private_ranges: false,
                deny_cloud_metadata: true,
            }
        );
        let insecure = IssuerNetworkPolicy::new("http://issuer.example.test", true)
            .expect("insecure issuer opt-in")
            .declared_jwks_fetch_policy();
        assert!(insecure.allow_http_non_loopback);
        assert!(insecure.deny_cloud_metadata);
        assert!(!insecure.allow_http_private_network);
    }
}

#[cfg(test)]
mod audit_logging_tests {
    #[test]
    fn the_default_filter_reports_audit_warnings() {
        let filter = super::operational_targets(tracing::Level::INFO);
        assert!(filter.would_enable("registry_platform_audit::writer", &tracing::Level::WARN));
    }
}
