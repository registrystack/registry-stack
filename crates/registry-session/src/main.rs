// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;
use std::process::ExitCode;

use registry_platform_config::{has_repeated_posture_flag, LoadedRuntimeConfig};
use registry_platform_posture::{declared, POSTURE_FLAG};
use registry_platform_yaml::Report;
use registry_session::command;
use registry_session::config::{LogLevel, RuntimeConfig};
use registry_session::gateway::{self, CheckedCommandFailure, Mode};
use registry_session::offline::{self, CheckRequest, OutputFormat};
use registry_session::runtime::{serve, Service};
use tracing::Level;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::prelude::*;

const LOG_VARIABLE: &str = "REGISTRY_SESSION_LOG";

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

fn checked_arguments(arguments: &[std::ffi::OsString]) -> bool {
    arguments.iter().skip(1).any(|argument| {
        let flag = argument.to_string_lossy();
        matches!(
            flag.split('=').next(),
            Some("--emit-checked-routes" | "--checked-route")
        )
    })
}

fn run_checked(arguments: Vec<std::ffi::OsString>) -> u8 {
    let mut stderr = std::io::stderr().lock();
    let matches = match command().try_get_matches_from(arguments) {
        Ok(matches) => matches,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            return if error.print().is_ok() { 0 } else { 3 };
        }
        Err(_) => return CheckedCommandFailure::Usage.report(&mut stderr),
    };
    let Some(path) = matches.get_one::<PathBuf>("runtime-config") else {
        return CheckedCommandFailure::Usage.report(&mut stderr);
    };
    let Some(envoy) = matches
        .subcommand_matches("gateway")
        .and_then(|command| command.subcommand_matches("envoy"))
    else {
        return CheckedCommandFailure::Usage.report(&mut stderr);
    };
    if !envoy.get_flag("emit-checked-routes") {
        return CheckedCommandFailure::Usage.report(&mut stderr);
    }
    let Some(assembled) = envoy.get_one::<PathBuf>("verify-assembled") else {
        return CheckedCommandFailure::Usage.report(&mut stderr);
    };
    if has_repeated_posture_flag() {
        return CheckedCommandFailure::Posture.report(&mut stderr);
    }
    let Ok(posture) = declared(matches.get_one::<String>(POSTURE_FLAG).map(String::as_str)) else {
        return CheckedCommandFailure::Posture.report(&mut stderr);
    };
    let selections = envoy
        .get_many::<String>("checked-route")
        .into_iter()
        .flatten()
        .cloned()
        .collect::<Vec<_>>();
    gateway::emit_checked_routes(
        path,
        assembled,
        posture,
        &selections,
        &mut std::io::stdout().lock(),
        &mut stderr,
    )
}

#[tokio::main]
async fn main() -> ExitCode {
    let arguments = std::env::args_os().collect::<Vec<_>>();
    if checked_arguments(&arguments) {
        // A panic in this one-shot offline dispatch must not print authored values.
        std::panic::set_hook(Box::new(|_| {}));
        let exit = std::panic::catch_unwind(|| run_checked(arguments)).unwrap_or_else(|_| {
            CheckedCommandFailure::Internal.report(&mut std::io::stderr().lock())
        });
        return ExitCode::from(exit);
    }
    let matches = command().get_matches_from(arguments);
    let given = matches.get_one::<PathBuf>("runtime-config");
    let Some(path) = given else {
        eprintln!("registry-session: --runtime-config is required");
        return ExitCode::from(2);
    };
    if has_repeated_posture_flag() {
        eprintln!("platform.posture.conflict: Declare --posture only once.");
        return ExitCode::from(2);
    }
    let flag = matches.get_one::<String>(POSTURE_FLAG).map(String::as_str);
    let posture = match declared(flag) {
        Ok(posture) => posture,
        Err(error) => {
            eprintln!(
                "{}: {}. {}",
                error.code(),
                error.message(),
                error.suggested_action()
            );
            return ExitCode::from(2);
        }
    };

    // The offline check writes its own report and reads no log setting.
    if let Some(("check", arguments)) = matches.subcommand() {
        let request = CheckRequest {
            runtime: path,
            posture,
            environment: arguments.get_flag("environment"),
            format: *arguments
                .get_one::<OutputFormat>("format")
                .expect("clap defaults --format"),
            deny_warnings: arguments.get_flag("deny-warnings"),
            identity_receipt: arguments
                .get_one::<PathBuf>("identity-receipt")
                .map(PathBuf::as_path),
        };
        return ExitCode::from(offline::run(
            &request,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        ));
    }

    if let Some(("gateway", gateway_arguments)) = matches.subcommand() {
        let Some(("envoy", arguments)) = gateway_arguments.subcommand() else {
            return ExitCode::from(2);
        };
        let result = if let Some(assembled) = arguments.get_one::<PathBuf>("verify-assembled") {
            gateway::verify_assembled(path, assembled, posture)
        } else {
            let mode = match (
                arguments.get_one::<PathBuf>("out"),
                arguments.get_one::<PathBuf>("check"),
            ) {
                (Some(out), _) => Mode::Write(out),
                (None, Some(check)) => Mode::Check(check),
                (None, None) => return ExitCode::from(2),
            };
            gateway::run_envoy(path, mode, posture)
        };
        return match result {
            Ok(posture) => {
                let warnings = posture.diagnostics(path);
                if !warnings.is_empty() {
                    let mut report = Report::new(warnings);
                    report.set_files_checked(1);
                    eprint!("{}", report.render_human());
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("registry-session: {error}");
                ExitCode::FAILURE
            }
        };
    }

    let environment_level = match std::env::var(LOG_VARIABLE) {
        Err(std::env::VarError::NotPresent) => None,
        value => match operational_log_level(value, LogLevel::Info) {
            Ok(level) => Some(level),
            Err(error) => {
                eprintln!("registry-session: {error}");
                return ExitCode::from(2);
            }
        },
    };

    // A refused runtime file is reported in the shared human shape on standard
    // error (CFG-DIAG-2), naming members and never their values.
    let loaded = match RuntimeConfig::load(path, posture) {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!("registry-session: {error}");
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
                .with_span_list(false),
        )
        .with(
            Targets::new()
                .with_target("registry_session", level)
                .with_target("registry_session_bin", level)
                .with_target("registry_platform_config::posture", Level::INFO)
                .with_target("registry_platform_config::secrets", Level::WARN),
        )
        .init();

    loaded.posture.log_startup_with_files(path, &[]);
    match run_serve(loaded).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("registry-session: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run_serve(loaded: LoadedRuntimeConfig<RuntimeConfig>) -> Result<(), String> {
    let public_bind = loaded.config.listener.bind.socket_addr();
    let check_bind = loaded.config.check_listener.socket_addr();
    let service = Service::build(loaded, None)
        .await
        .map_err(|error| error.to_string())?;
    let public = tokio::net::TcpListener::bind(public_bind)
        .await
        .map_err(|error| format!("could not listen on {public_bind}: {error}"))?;
    let check = tokio::net::TcpListener::bind(check_bind)
        .await
        .map_err(|error| format!("could not listen on {check_bind}: {error}"))?;
    tracing::info!(%public_bind, %check_bind, "the session service is listening");
    serve(public, check, service)
        .await
        .map_err(|error| format!("the session service stopped: {error}"))?;
    tracing::info!("the session service stopped");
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
        assert_eq!(
            operational_log_level(Err(std::env::VarError::NotPresent), LogLevel::Warn),
            Ok(Level::WARN)
        );
        assert_eq!(
            operational_log_level(Ok("error".to_owned()), LogLevel::Warn),
            Ok(Level::ERROR)
        );
        assert!(operational_log_level(Ok("debug".to_owned()), LogLevel::Info).is_err());
    }
}
