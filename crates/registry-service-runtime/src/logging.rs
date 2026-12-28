// SPDX-License-Identifier: Apache-2.0

use super::Product;
use registry_platform_audit::AUDIT_WRITER_LOG_TARGET;
use registry_platform_config::logging::operational_targets;
use tracing_subscriber::{
    filter::{LevelFilter, Targets},
    fmt::writer::MakeWriterExt,
    prelude::*,
};

fn product_targets(product: Product, level: LevelFilter) -> Targets {
    let crates: &[&str] = match product {
        Product::Breg => &["registry_breg"],
        Product::Casework => &["registry_casework", "registry_casework_breg"],
        Product::Coordinator => &["registry_coordinator"],
        Product::Messaging => &["registry_messaging", "registry_messaging_core"],
        Product::Evidence => &["registry_evidence"],
    };
    Targets::from_iter(operational_targets(crates, level))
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
        .with(product_targets(product, level))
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
            let targets = product_targets(service, LevelFilter::ERROR);
            assert!(targets.would_enable(AUDIT_WRITER_LOG_TARGET, &tracing::Level::WARN));
            assert!(targets.would_enable(
                "registry_platform_hooks::delivery::binding",
                &tracing::Level::WARN
            ));
            assert!(!targets.would_enable("hyper", &tracing::Level::ERROR));
            assert!(
                !targets.would_enable("registry_platform_config::posture", &tracing::Level::INFO)
            );
        }
    }

    #[test]
    fn evidence_logs_product_events_without_dependency_traces() {
        let targets = product_targets(Product::Evidence, LevelFilter::INFO);
        assert!(targets.would_enable("registry_evidence::server", &tracing::Level::INFO));
        assert!(!targets.would_enable("registry_evidence::server", &tracing::Level::DEBUG));
        assert!(!targets.would_enable("hyper", &tracing::Level::ERROR));
    }
}
