// SPDX-License-Identifier: Apache-2.0
use registry_platform_audit::AUDIT_WRITER_LOG_TARGET;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::prelude::*;

fn operational_targets() -> Targets {
    Targets::new()
        .with_target("registry_coordinator", LevelFilter::INFO)
        .with_target("registry_platform_config::posture", LevelFilter::INFO)
        .with_target(AUDIT_WRITER_LOG_TARGET, tracing::Level::WARN)
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    initialize_logging();
    registry_coordinator::service::run().await
}

/// JSON lines on standard error for Coordinator operations and platform
/// startup and audit writer notices.
fn initialize_logging() {
    tracing_subscriber::registry()
        .with(operational_targets())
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
        let filter = super::operational_targets();
        assert!(filter.would_enable("registry_platform_audit::writer", &tracing::Level::WARN));
    }
}
