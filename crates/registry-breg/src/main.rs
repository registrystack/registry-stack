// SPDX-License-Identifier: Apache-2.0
//! Base Registry Engine process entry point.

use clap::Parser;
use registry_breg::cli::Arguments;
use registry_breg::startup::{
    map_runtime_config_error, operational_log_level, select_operational_log_level, serve,
    OperationalEvent, StartupError, StartupInputs,
};
use registry_platform_audit::AUDIT_WRITER_LOG_TARGET;
use registry_platform_config::logging::operational_targets;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::writer::MakeWriterExt;
use tracing_subscriber::prelude::*;

#[tokio::main]
async fn main() {
    let arguments = Arguments::parse();
    let declared = match registry_platform_config::declared(arguments.posture.as_deref()) {
        Ok(declared) => declared,
        Err(error) => {
            eprintln!(
                "{}: {}\n{}",
                error.code(),
                error.message(),
                error.suggested_action()
            );
            std::process::exit(2);
        }
    };
    let environment_log_level = match std::env::var("BREG_LOG") {
        Ok(value) => match operational_log_level(Some(&value)) {
            Ok(_) => Some(value),
            Err(error) => {
                initialize_logging(LevelFilter::ERROR);
                OperationalEvent::StoppedWithError(error).emit();
                std::process::exit(2);
            }
        },
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            initialize_logging(LevelFilter::ERROR);
            OperationalEvent::StoppedWithError(registry_breg::startup::StartupError::Logging)
                .emit();
            std::process::exit(2);
        }
    };

    if !arguments.runtime_config.is_absolute() {
        initialize_logging(
            select_operational_log_level(environment_log_level.as_deref(), "info")
                .expect("the environment log level was validated"),
        );
        OperationalEvent::Stopped.emit();
        std::process::exit(2);
    }
    let inputs = match StartupInputs::load(&arguments.runtime_config, declared) {
        Ok(inputs) => inputs,
        Err(error) => {
            initialize_logging(
                select_operational_log_level(environment_log_level.as_deref(), "info")
                    .expect("the environment log level was validated"),
            );
            OperationalEvent::StartupBegan.emit();
            // The operator reads every reader diagnostic, with its position
            // and fix, on stderr; the operational log on stdout carries only
            // the closed refusal class.
            let error = match error {
                StartupError::RuntimeConfig(cause) => {
                    let refused =
                        if cause.diagnostics(None).iter().any(|diagnostic| {
                            diagnostic.code == "breg.posture.placeholder-identity"
                        }) {
                            "its deployment posture was refused"
                        } else {
                            "its runtime configuration was refused"
                        };
                    eprintln!("breg did not start: {refused}.");
                    eprint!("{}", cause.render_human(Some(&arguments.runtime_config)));
                    map_runtime_config_error(cause)
                }
                other => other,
            };
            OperationalEvent::StoppedWithError(error).emit();
            std::process::exit(1);
        }
    };
    let level = select_operational_log_level(
        environment_log_level.as_deref(),
        inputs.config().log_level().as_str(),
    )
    .expect("the environment and runtime log levels were validated");
    initialize_logging(level);
    OperationalEvent::StartupBegan.emit();
    let clients_unrestricted = inputs
        .config()
        .authentication()
        .oidc()
        .admits_every_client();
    let prepared = match inputs.prepare().await {
        Ok(prepared) => prepared,
        Err(error) => {
            if let StartupError::RuntimeConfig(ref cause) = error {
                eprint!("{}", cause.render_human(Some(&arguments.runtime_config)));
            }
            if let StartupError::RowPoliciesOutdated {
                ref policies,
                remedy,
            } = error
            {
                eprintln!(
                    "breg did not start. {}.",
                    registry_breg::migration::outdated_row_policies_message(policies, remedy)
                );
            }
            OperationalEvent::StoppedWithError(error).emit();
            std::process::exit(1);
        }
    };
    OperationalEvent::RoleMode(prepared.role_mode()).emit();
    if clients_unrestricted {
        OperationalEvent::ClientsUnrestricted.emit();
    }
    for advisory in prepared.postgres_advisories() {
        OperationalEvent::PostgresBaselineAdvisory(advisory.clone()).emit();
    }
    if !prepared.blocked_hook_deliveries().is_empty() {
        OperationalEvent::HookDeliveriesBlocked.emit();
    }
    if let Err(error) = serve(prepared).await {
        OperationalEvent::StoppedWithError(error).emit();
        std::process::exit(1);
    }
}

fn initialize_logging(level: LevelFilter) {
    let filter = Targets::from_iter(operational_targets(&["registry_breg"], level));
    tracing_subscriber::registry()
        .with(filter)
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
        .init();
}
