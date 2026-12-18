// SPDX-License-Identifier: Apache-2.0

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use registry_platform_audit::AUDIT_WRITER_LOG_TARGET;
use registry_platform_config::{has_repeated_posture_flag, LoadedRuntimeConfig};
use registry_platform_posture::{declared, POSTURE_FLAG};
use registry_platform_yaml::Report;
use registry_session::command;
use registry_session::config::{LogLevel, RuntimeConfig};
use registry_session::gateway::{self, Mode};
use registry_session::offline::{self, CheckRequest, OutputFormat};
use registry_session::runtime::{
    call_context_public_jwks, serve, write_call_context_key, CallContextKeyAlgorithm, Service,
};
use tracing::Level;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::writer::MakeWriterExt;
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

fn operational_targets(level: Level) -> Targets {
    Targets::new()
        .with_target("registry_session", level)
        .with_target("registry_session_bin", level)
        .with_target("registry_platform_config::posture", Level::INFO)
        .with_target("registry_platform_config::secrets", Level::WARN)
        .with_target(AUDIT_WRITER_LOG_TARGET, tracing::Level::WARN)
}

/// Write a new call-context signing key and name it on standard output by
/// algorithm, kid and path. The private key goes only to the file.
fn generate_call_context_key(arguments: &clap::ArgMatches) -> ExitCode {
    let output = arguments
        .get_one::<PathBuf>("output")
        .expect("clap requires --output");
    let Some(algorithm) = arguments
        .get_one::<String>("algorithm")
        .and_then(|name| CallContextKeyAlgorithm::from_name(name))
    else {
        return ExitCode::from(2);
    };
    match write_call_context_key(algorithm, output) {
        Ok(kid) => {
            println!(
                "Wrote a new {} call-context key with kid {kid} to {}.",
                algorithm.jwa_name(),
                output.display()
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("registry-session: {error}");
            ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let matches = command().get_matches();
    // Generating a call-context key comes before any runtime file exists, so
    // it needs none.
    if let Some(("call-context", call_context_arguments)) = matches.subcommand() {
        if let Some(("generate-key", arguments)) = call_context_arguments.subcommand() {
            return generate_call_context_key(arguments);
        }
    }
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
            match arguments.get_one::<PathBuf>("route-inventory-out") {
                Some(out) => gateway::write_verified_route_inventory(
                    path,
                    assembled,
                    out,
                    arguments
                        .get_one::<String>("checked-route")
                        .expect("inventory requires a module"),
                    posture,
                ),
                None => gateway::verify_assembled_with_door_ports(
                    path,
                    assembled,
                    posture,
                    arguments.get_one::<u16>("functions-door-port").copied(),
                    arguments.get_one::<u16>("review-door-port").copied(),
                ),
            }
        } else if let Some(out) = arguments.get_one::<PathBuf>("standalone-out") {
            let listen = *arguments
                .get_one::<SocketAddr>("listen")
                .expect("standalone output requires --listen");
            let upstreams = arguments
                .get_many::<String>("upstream")
                .into_iter()
                .flatten()
                .map(String::as_str);
            let tls = arguments
                .get_one::<PathBuf>("tls-certificate")
                .zip(arguments.get_one::<PathBuf>("tls-key"))
                .map(|(certificate, key)| gateway::StandaloneTls { certificate, key });
            gateway::write_standalone(path, out, listen, upstreams, tls, posture)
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

    if let Some(("call-context", call_context_arguments)) = matches.subcommand() {
        let Some(("public-jwks", _)) = call_context_arguments.subcommand() else {
            return ExitCode::from(2);
        };
        let loaded = match RuntimeConfig::load(path, posture) {
            Ok(loaded) => loaded,
            Err(error) => {
                eprintln!("registry-session: {error}");
                return ExitCode::FAILURE;
            }
        };
        let jwks = match call_context_public_jwks(&loaded) {
            Ok(jwks) => jwks,
            Err(error) => {
                eprintln!("registry-session: {error}");
                return ExitCode::FAILURE;
            }
        };
        let mut stdout = std::io::stdout().lock();
        if let Err(error) = stdout
            .write_all(jwks.as_bytes())
            .and_then(|()| stdout.flush())
        {
            eprintln!("registry-session: could not write public JWKS: {error}");
            return ExitCode::FAILURE;
        }
        let warnings = loaded.posture.diagnostics(path);
        if !warnings.is_empty() {
            let mut report = Report::new(warnings);
            report.set_files_checked(1);
            eprint!("{}", report.render_human());
        }
        return ExitCode::SUCCESS;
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
                .with_span_list(false)
                .with_writer(
                    std::io::stderr
                        .with_filter(|meta| meta.target() == AUDIT_WRITER_LOG_TARGET)
                        .or_else(std::io::stdout),
                ),
        )
        .with(operational_targets(level))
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
    let pass_bind = loaded
        .config
        .pass_check_listener
        .map(registry_platform_config::ListenerBind::socket_addr);
    let review_bind = loaded
        .config
        .review_check_listener
        .map(registry_platform_config::ListenerBind::socket_addr);
    let machine_bind = loaded
        .config
        .machine_check_listener
        .map(registry_platform_config::ListenerBind::socket_addr);
    let webhook_bind = loaded
        .config
        .webhook_check_listener
        .map(registry_platform_config::ListenerBind::socket_addr);
    let service = Service::build(loaded, None)
        .await
        .map_err(|error| error.to_string())?;
    let public = tokio::net::TcpListener::bind(public_bind)
        .await
        .map_err(|error| format!("could not listen on {public_bind}: {error}"))?;
    let check = tokio::net::TcpListener::bind(check_bind)
        .await
        .map_err(|error| format!("could not listen on {check_bind}: {error}"))?;
    let pass = match pass_bind {
        Some(pass_bind) => Some(
            tokio::net::TcpListener::bind(pass_bind)
                .await
                .map_err(|error| format!("could not listen on {pass_bind}: {error}"))?,
        ),
        None => None,
    };
    let review = match review_bind {
        Some(bind) => Some(
            tokio::net::TcpListener::bind(bind)
                .await
                .map_err(|error| format!("could not listen on {bind}: {error}"))?,
        ),
        None => None,
    };
    let machine = match machine_bind {
        Some(bind) => Some(
            tokio::net::TcpListener::bind(bind)
                .await
                .map_err(|error| format!("could not listen on {bind}: {error}"))?,
        ),
        None => None,
    };
    let webhook = match webhook_bind {
        Some(bind) => Some(
            tokio::net::TcpListener::bind(bind)
                .await
                .map_err(|error| format!("could not listen on {bind}: {error}"))?,
        ),
        None => None,
    };
    tracing::info!(
        %public_bind,
        %check_bind,
        pass_bind = pass_bind.map(tracing::field::display),
        review_bind = review_bind.map(tracing::field::display),
        machine_bind = machine_bind.map(tracing::field::display),
        webhook_bind = webhook_bind.map(tracing::field::display),
        "the session service is listening"
    );
    serve(public, check, pass, review, machine, webhook, service)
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

#[cfg(test)]
mod audit_logging_tests {
    #[test]
    fn the_default_filter_reports_audit_warnings() {
        let filter = super::operational_targets(tracing::Level::INFO);
        assert!(filter.would_enable("registry_platform_audit::writer", &tracing::Level::WARN));
    }
}
