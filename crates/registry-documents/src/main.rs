// SPDX-License-Identifier: Apache-2.0

//! The `documents` binary entry point.

use registry_documents::runtime::{command, operational_log_level, run};
use registry_platform_audit::AUDIT_WRITER_LOG_TARGET;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::prelude::*;

#[tokio::main]
async fn main() {
    // Arguments are parsed first, so `--version` and `--help` answer whatever
    // `DOCUMENTS_LOG` holds; a command still refuses an invalid level.
    let matches = command().get_matches();
    let level = match operational_log_level(std::env::var("DOCUMENTS_LOG").ok().as_deref()) {
        Ok(level) => level,
        Err(error) => {
            eprintln!("documents: {error}");
            std::process::exit(2);
        }
    };
    initialize_logging(level);

    if registry_platform_config::has_repeated_posture_flag() {
        eprintln!("documents: [platform.posture.conflict] Declare --posture only once.");
        std::process::exit(2);
    }
    let declared = match registry_platform_config::declared(
        matches.get_one::<String>("posture").map(String::as_str),
    ) {
        Ok(declared) => declared,
        Err(error) => {
            eprintln!(
                "{}: {} {}",
                error.code(),
                error.message(),
                error.suggested_action()
            );
            std::process::exit(2);
        }
    };
    if let Err(error) = run(&matches, declared).await {
        eprintln!("documents: {error}");
        std::process::exit(1);
    }
}

/// JSON lines on standard error for Document Store operations and platform
/// startup and audit writer notices.
fn operational_targets(level: LevelFilter) -> Targets {
    Targets::new()
        .with_target("registry_documents", level)
        .with_target("registry_documents_core", level)
        .with_target("registry_platform_config::posture", level)
        .with_target(AUDIT_WRITER_LOG_TARGET, tracing::Level::WARN)
}

fn initialize_logging(level: LevelFilter) {
    let filter = operational_targets(level);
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

#[cfg(test)]
mod audit_logging_tests {
    #[test]
    fn the_default_filter_reports_audit_warnings() {
        let filter = super::operational_targets(tracing_subscriber::filter::LevelFilter::INFO);
        assert!(filter.would_enable("registry_platform_audit::writer", &tracing::Level::WARN));
    }
}
