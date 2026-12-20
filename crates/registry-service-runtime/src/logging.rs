// SPDX-License-Identifier: Apache-2.0

use super::Product;
use registry_platform_audit::AUDIT_WRITER_LOG_TARGET;
use tracing_subscriber::{
    filter::{LevelFilter, Targets},
    fmt::writer::MakeWriterExt,
    prelude::*,
};

fn operational_targets(product: Product, level: LevelFilter) -> Targets {
    let targets = Targets::new()
        .with_target("registry_platform_config::posture", level)
        .with_target(AUDIT_WRITER_LOG_TARGET, tracing::Level::WARN);
    match product {
        Product::Breg => targets.with_target("registry_breg", level),
        Product::Casework => targets
            .with_target("registry_casework", level)
            .with_target("registry_casework_breg", level),
        Product::Coordinator => targets.with_target("registry_coordinator", level),
        Product::Messaging => targets
            .with_target("registry_messaging", level)
            .with_target("registry_messaging_core", level),
        Product::Evidence => targets.with_target("registry_evidence", level),
    }
}

pub(super) fn initialize(product: Product, level: LevelFilter) {
    // Messaging reserves stdout for its audit destination. BReg and
    // Casework send operational events there but keep writer notices on stderr.
    let stderr_only = matches!(
        product,
        Product::Coordinator | Product::Messaging | Product::Evidence
    );
    let writer = std::io::stderr
        .with_filter(move |meta| stderr_only || meta.target() == AUDIT_WRITER_LOG_TARGET)
        .or_else(std::io::stdout);
    tracing_subscriber::registry()
        .with(operational_targets(product, level))
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_target(matches!(product, Product::Evidence))
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(writer),
        )
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_warnings_survive_product_error_only_logging() {
        for service in [
            Product::Breg,
            Product::Casework,
            Product::Messaging,
            Product::Coordinator,
            Product::Evidence,
        ] {
            let targets = operational_targets(service, LevelFilter::ERROR);
            assert!(targets.would_enable(AUDIT_WRITER_LOG_TARGET, &tracing::Level::WARN));
            assert!(!targets.would_enable("hyper", &tracing::Level::ERROR));
            assert!(
                !targets.would_enable("registry_platform_config::posture", &tracing::Level::INFO)
            );
        }
    }

    #[test]
    fn evidence_logs_product_events_without_dependency_traces() {
        let targets = operational_targets(Product::Evidence, LevelFilter::INFO);
        assert!(targets.would_enable("registry_evidence::server", &tracing::Level::INFO));
        assert!(!targets.would_enable("registry_evidence::server", &tracing::Level::DEBUG));
        assert!(!targets.would_enable("hyper", &tracing::Level::ERROR));
    }
}
