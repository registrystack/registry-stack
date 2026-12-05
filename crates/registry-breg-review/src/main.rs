// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;
use std::process::ExitCode;

use registry_breg_review::check::{self, CheckRequest, OutputFormat};
use registry_breg_review::{command, router_with_posture, serve, LogLevel, RuntimeConfig};
use registry_platform_audit::AUDIT_WRITER_LOG_TARGET;
use tracing::Level;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::writer::MakeWriterExt;
use tracing_subscriber::prelude::*;

const LOG_VARIABLE: &str = "BREG_REVIEW_LOG";

/// The operational log level. The vocabulary is closed so a typo cannot
/// silently turn logging off or on.
fn operational_log_level(
    value: Result<String, std::env::VarError>,
    configured: LogLevel,
) -> Result<Level, String> {
    match value {
        Err(std::env::VarError::NotPresent) => Ok(match configured {
            LogLevel::Error => Level::ERROR,
            LogLevel::Warn => Level::WARN,
            LogLevel::Info => Level::INFO,
        }),
        Ok(value) => match value.as_str() {
            "error" => Ok(Level::ERROR),
            "warn" => Ok(Level::WARN),
            "info" => Ok(Level::INFO),
            _ => Err(format!(
                "{LOG_VARIABLE} must be one of error, warn, or info"
            )),
        },
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{LOG_VARIABLE} must be one of error, warn, or info"
        )),
    }
}

fn operational_targets(level: Level) -> Targets {
    Targets::new()
        .with_target("breg_review", level)
        .with_target("registry_breg_review", level)
        .with_target("registry_platform_config::posture", Level::INFO)
        .with_target(AUDIT_WRITER_LOG_TARGET, tracing::Level::WARN)
}

#[tokio::main]
async fn main() -> ExitCode {
    let matches = command().get_matches();
    let path = matches
        .get_one::<PathBuf>("runtime-config")
        .expect("clap requires --runtime-config");
    let flag = matches.get_one::<String>("posture").map(String::as_str);
    let production = matches
        .subcommand_matches("check")
        .is_some_and(|args| args.get_flag("production"));
    let usage_error = |code: &str, message: &str, action: &str| {
        if matches
            .subcommand_matches("check")
            .and_then(|args| args.get_one::<OutputFormat>("format"))
            == Some(&OutputFormat::Json)
        {
            println!(
                "{}",
                serde_json::json!({
                    "apiVersion": "id.registrystack.org/formats/breg/review-ctl-report/v1alpha1",
                    "kind": "BRegReviewCtlReport",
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

    // The offline check writes its own report and reads no log setting.
    if let Some(("check", arguments)) = matches.subcommand() {
        let request = CheckRequest {
            runtime: path,
            environment: arguments.get_flag("environment"),
            format: *arguments
                .get_one::<OutputFormat>("format")
                .expect("clap defaults --format"),
            posture: declared,
            deny_warnings: arguments.get_flag("deny-warnings"),
        };
        return ExitCode::from(check::run(
            &request,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        ));
    }

    let environment_level = match std::env::var(LOG_VARIABLE) {
        Err(std::env::VarError::NotPresent) => None,
        value => match operational_log_level(value, LogLevel::Info) {
            Ok(level) => Some(level),
            Err(error) => {
                eprintln!("breg-review: {error}");
                return ExitCode::from(2);
            }
        },
    };

    // A refused runtime file is reported in the shared human shape on
    // standard error (CFG-DIAG-2), naming members and never their values.
    let loaded = match RuntimeConfig::load_with_posture(path, declared) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("breg-review: {error}");
            return ExitCode::FAILURE;
        }
    };
    let level = environment_level.unwrap_or_else(|| {
        operational_log_level(Err(std::env::VarError::NotPresent), loaded.config.log_level)
            .expect("the runtime log level was validated")
    });
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_target(false)
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(
                    std::io::stderr
                        .with_filter(|meta| meta.target() == AUDIT_WRITER_LOG_TARGET)
                        .or_else(std::io::stdout),
                ),
        )
        .with(operational_targets(level))
        .init();

    // Startup refusals go to standard error, apart from the JSON operational
    // log on standard output, and name the failing field without its value.
    loaded.posture.log_startup();
    match run_serve(loaded).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("breg-review: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run_serve(
    loaded: registry_platform_config::LoadedRuntimeConfig<RuntimeConfig>,
) -> Result<(), String> {
    let bind = loaded.config.listener.bind.socket_addr();
    let router = router_with_posture(loaded)
        .await
        .map_err(|error| error.to_string())?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|error| format!("could not listen on {bind}: {error}"))?;
    tracing::info!(%bind, "the review page is listening");
    serve(listener, router)
        .await
        .map_err(|error| format!("the review page stopped: {error}"))?;
    tracing::info!("the review page stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_is_well_formed() {
        command().debug_assert();
    }

    #[test]
    fn the_log_level_vocabulary_is_closed() {
        use registry_breg_review::LogLevel;

        assert_eq!(
            operational_log_level(Err(std::env::VarError::NotPresent), LogLevel::Info),
            Ok(Level::INFO)
        );
        assert_eq!(
            operational_log_level(Err(std::env::VarError::NotPresent), LogLevel::Warn),
            Ok(Level::WARN)
        );
        assert_eq!(
            operational_log_level(Ok("error".to_owned()), LogLevel::Warn),
            Ok(Level::ERROR)
        );
        assert_eq!(
            operational_log_level(Ok("warn".to_owned()), LogLevel::Info),
            Ok(Level::WARN)
        );
        assert!(operational_log_level(Ok("debug".to_owned()), LogLevel::Info).is_err());
        assert!(operational_log_level(Ok("trace".to_owned()), LogLevel::Info).is_err());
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
