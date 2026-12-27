// SPDX-License-Identifier: Apache-2.0

//! The operational log of a product binary: the closed level vocabulary and
//! the targets every product shows.

use tracing::level_filters::LevelFilter;

/// Where every product declares its posture at startup.
pub const POSTURE_LOG_TARGET: &str = "registry_platform_config::posture";
/// `registry_platform_audit::AUDIT_WRITER_LOG_TARGET`, which this crate does
/// not depend on.
const AUDIT_WRITER_LOG_TARGET: &str = "registry_platform_audit::writer";
/// The platform notices an operator must act on: a failing audit writer, a
/// blocked hook delivery, a secret file that production refuses.
const NOTICE_LOG_TARGETS: [&str; 3] = [
    AUDIT_WRITER_LOG_TARGET,
    "registry_platform_hooks",
    "registry_platform_config::secrets",
];

/// The level `name` selects. The vocabulary is closed, so a typo cannot
/// silently turn logging off and a tracing directive cannot turn a
/// dependency's logging on.
#[must_use]
pub fn operational_log_level(name: &str) -> Option<LevelFilter> {
    match name {
        "error" => Some(LevelFilter::ERROR),
        "warn" => Some(LevelFilter::WARN),
        "info" => Some(LevelFilter::INFO),
        _ => None,
    }
}

/// The level the environment variable `variable` selects, or `None` when it
/// is not set.
///
/// # Errors
///
/// Names the variable and the accepted levels, never the refused value.
pub fn environment_log_level(variable: &str) -> Result<Option<LevelFilter>, String> {
    let Some(value) = std::env::var_os(variable) else {
        return Ok(None);
    };
    value
        .to_str()
        .and_then(operational_log_level)
        .map(Some)
        .ok_or_else(|| format!("{variable} must be one of error, warn, or info"))
}

/// The targets a product's operational log shows: its own crates and its
/// posture at `level`, and the platform's notices at `level` or `warn`,
/// whichever shows more. Collect them in a `tracing_subscriber` `Targets`
/// filter, which shows nothing else.
pub fn operational_targets<'a>(
    products: &'a [&'a str],
    level: LevelFilter,
) -> impl Iterator<Item = (&'a str, LevelFilter)> {
    let notices = NOTICE_LOG_TARGETS.map(|target| (target, level.max(LevelFilter::WARN)));
    std::iter::once((POSTURE_LOG_TARGET, level))
        .chain(notices)
        .chain(products.iter().map(move |target| (*target, level)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_level_vocabulary_is_closed() {
        for (name, level) in [
            ("error", LevelFilter::ERROR),
            ("warn", LevelFilter::WARN),
            ("info", LevelFilter::INFO),
        ] {
            assert_eq!(operational_log_level(name), Some(level));
        }
        for refused in ["debug", "trace", "off", "Info", "", "registry_breg=info"] {
            assert_eq!(operational_log_level(refused), None, "{refused:?}");
        }
        // Cargo sets this one, and it is never a level.
        assert_eq!(
            environment_log_level("CARGO_PKG_NAME"),
            Err("CARGO_PKG_NAME must be one of error, warn, or info".to_owned())
        );
        assert_eq!(environment_log_level("REGISTRY_NO_SUCH_VARIABLE"), Ok(None));
    }

    #[test]
    fn a_level_quietens_the_product_and_its_posture_but_no_notice() {
        for level in [LevelFilter::ERROR, LevelFilter::WARN, LevelFilter::INFO] {
            let targets: Vec<_> = operational_targets(&["registry_example"], level).collect();
            let notices = level.max(LevelFilter::WARN);
            assert_eq!(
                targets,
                [
                    ("registry_platform_config::posture", level),
                    ("registry_platform_audit::writer", notices),
                    ("registry_platform_hooks", notices),
                    ("registry_platform_config::secrets", notices),
                    ("registry_example", level),
                ]
            );
        }
    }
}
