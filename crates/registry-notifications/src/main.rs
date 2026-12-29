// SPDX-License-Identifier: Apache-2.0

//! The `notifications` binary entry point.

use registry_notifications::dispatch::Transports;
use registry_notifications::runtime::{command, operational_log_level, run};
use registry_platform_config::logging::operational_targets;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::prelude::*;

#[tokio::main]
async fn main() {
    // Help and version answer without requiring valid operational settings.
    let matches = command().get_matches();
    if registry_platform_config::has_repeated_posture_flag() {
        eprintln!("notifications: [platform.posture.conflict] Declare --posture only once.");
        std::process::exit(2);
    }
    let flag = matches.get_one::<String>("posture").map(String::as_str);
    let posture = match registry_platform_config::declared(flag) {
        Ok(posture) => posture,
        Err(error) => {
            eprintln!(
                "notifications: {}: {}\n  next: {}",
                error.code(),
                error.message(),
                error.suggested_action()
            );
            std::process::exit(2);
        }
    };
    let level = match operational_log_level(std::env::var("NOTIFICATIONS_LOG").ok().as_deref()) {
        Ok(level) => level,
        Err(error) => {
            eprintln!("notifications: {error}");
            std::process::exit(2);
        }
    };
    initialize_logging(level);

    if let Err(error) = run(&matches, posture, Transports::new()).await {
        if let registry_notifications::runtime::RuntimeError::Activation(
            registry_notifications::activation::ActivationError::PostureMismatch {
                message,
                action,
            },
        ) = error
        {
            eprintln!(
                "notifications: {}: {message}\n  next: {action}",
                registry_notifications::activation::POSTURE_MISMATCH
            );
        } else {
            eprintln!("notifications: {error}");
        }
        std::process::exit(1);
    }
}

/// JSON lines on standard error. A stdout audit destination carries audit
/// entries alone.
fn initialize_logging(level: LevelFilter) {
    let filter = Targets::from_iter(operational_targets(
        &["registry_notifications", "registry_notifications_core"],
        level,
    ));
    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_target(false)
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(std::io::stderr),
        )
        .init();
}
