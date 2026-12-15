// SPDX-License-Identifier: Apache-2.0
//! Operator lifecycle for one bounded snapshot-coverage rebaseline.
//!
//! The command using this module should be exposed as maintenance tooling. It
//! opens only the configured migration connection, verifies the active package
//! binding from the runtime configuration, and delegates all database mutation
//! to `registry_breg::history_rebaseline`.

use std::fs::File;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use registry_breg::audit::RegistryAudit;
use registry_breg::history_rebaseline::{
    rebaseline_history_coverage_with_connection, HistoryRebaselineError, HistoryRebaselineOutcome,
    HistoryRebaselineRequest, HistoryRebaselineTimeouts,
};
use registry_breg::migration::operator_reference_is_well_formed;
use registry_breg::package::PackageError;
use registry_breg::postgres::RegistryLockKey;
use registry_breg::runtime_config::{load_runtime_config, RuntimeConfigError};
use registry_platform_canonical_json::parse_json_strict;
use serde::{Deserialize, Serialize};

use crate::active_registry::{recorded_active_identity, ActiveRegistryError};
use crate::safe_path::SafeEntry;

const MAX_REBASELINE_REQUEST_BYTES: u64 = 16 * 1024;

#[derive(Debug)]
pub(crate) enum HistoryRebaselineLifecycleError {
    RuntimeConfigPath,
    /// The companion audit destination could not be opened.
    Audit,
    RequestFile,
    RequestDocument,
    RuntimeConfig(RuntimeConfigError),
    Package(PackageError),
    ActiveRegistry(ActiveRegistryError),
    DatabaseConfiguration,
    TimeoutConfiguration,
    Runtime,
    Rebaseline(HistoryRebaselineError),
}

pub(crate) struct HistoryRebaselineLifecycleRequest<'a> {
    pub runtime_config: &'a Path,
    pub request_file: &'a Path,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HistoryRebaselineLifecycleOutcome {
    pub package_revision: String,
    pub baseline_position: i64,
    pub verified_entity_count: u64,
    pub verified_record_count: u64,
    pub previous_coverage_baseline_position: i64,
    pub previous_unavailable_after_position: Option<i64>,
}

pub(crate) fn run(
    posture: registry_platform_config::DeclaredPosture,
    request: HistoryRebaselineLifecycleRequest<'_>,
) -> Result<HistoryRebaselineLifecycleOutcome, HistoryRebaselineLifecycleError> {
    if !request.runtime_config.is_absolute() {
        return Err(HistoryRebaselineLifecycleError::RuntimeConfigPath);
    }
    let rebaseline = load_rebaseline_request(request.request_file)?;
    let config = load_runtime_config(request.runtime_config, posture)
        .map_err(HistoryRebaselineLifecycleError::RuntimeConfig)?;
    let package = config
        .load_active_package()
        .map_err(HistoryRebaselineLifecycleError::Package)?;
    let migration_connection = config
        .migration_database_connection_config()
        .map_err(|_| HistoryRebaselineLifecycleError::DatabaseConfiguration)?;
    config
        .audit_profile()
        .map_err(HistoryRebaselineLifecycleError::RuntimeConfig)?;
    let lock_key = RegistryLockKey::derive(&package.manifest().package_id)
        .map_err(|_| HistoryRebaselineLifecycleError::DatabaseConfiguration)?
        .for_posture(config.posture());
    let timeouts = HistoryRebaselineTimeouts::new(
        bounded_timeout(config.operational_timeouts().migration_lock)?,
        bounded_timeout(config.operational_timeouts().migration_statement)?,
    )
    .map_err(|_| HistoryRebaselineLifecycleError::TimeoutConfiguration)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| HistoryRebaselineLifecycleError::Runtime)?;
    let expected = recorded_active_identity(&runtime, &config, &migration_connection, &package)
        .map_err(HistoryRebaselineLifecycleError::ActiveRegistry)?;
    let audit = runtime
        .block_on(RegistryAudit::open_companion(&config))
        .map_err(|_| HistoryRebaselineLifecycleError::Audit)?;
    let outcome = runtime
        .block_on(rebaseline_history_coverage_with_connection(
            &migration_connection,
            HistoryRebaselineRequest {
                expected: &expected,
                migration_role: config.database().roles().migration(),
                lock_key,
                timeouts,
                audit: &audit,
                operator_reference: &rebaseline.operator_reference,
                registry: package.registry(),
            },
        ))
        .map_err(HistoryRebaselineLifecycleError::Rebaseline)?;
    Ok(outcome_report(expected.package_digest, outcome))
}

fn outcome_report(
    package_revision: String,
    outcome: HistoryRebaselineOutcome,
) -> HistoryRebaselineLifecycleOutcome {
    HistoryRebaselineLifecycleOutcome {
        package_revision,
        baseline_position: outcome.baseline_position,
        verified_entity_count: outcome.verified_entity_count,
        verified_record_count: outcome.verified_record_count,
        previous_coverage_baseline_position: outcome.previous_coverage_baseline_position,
        previous_unavailable_after_position: outcome.previous_unavailable_after_position,
    }
}

fn bounded_timeout(timeout: Duration) -> Result<Duration, HistoryRebaselineLifecycleError> {
    if timeout.is_zero() || timeout > Duration::from_secs(60 * 60) {
        return Err(HistoryRebaselineLifecycleError::TimeoutConfiguration);
    }
    Ok(timeout)
}

/// The request carries the operator reference and nothing else: a rebaseline
/// names no record, erases nothing, and reads its scope from the active
/// package, so an erasure-shaped document is refused rather than reinterpreted.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawHistoryRebaselineRequest {
    operator_reference: String,
}

fn load_rebaseline_request(
    path: &Path,
) -> Result<RawHistoryRebaselineRequest, HistoryRebaselineLifecycleError> {
    if !path.is_absolute() {
        return Err(HistoryRebaselineLifecycleError::RequestFile);
    }
    let bytes = read_owner_only_request_file(path)?;
    parse_rebaseline_request_bytes(&bytes)
}

fn parse_rebaseline_request_bytes(
    bytes: &[u8],
) -> Result<RawHistoryRebaselineRequest, HistoryRebaselineLifecycleError> {
    let value: serde_json::Value =
        parse_json_strict(bytes).map_err(|_| HistoryRebaselineLifecycleError::RequestDocument)?;
    let request: RawHistoryRebaselineRequest = serde_json::from_value(value)
        .map_err(|_| HistoryRebaselineLifecycleError::RequestDocument)?;
    if !operator_reference_is_well_formed(&request.operator_reference) {
        return Err(HistoryRebaselineLifecycleError::RequestDocument);
    }
    Ok(request)
}

fn read_owner_only_request_file(path: &Path) -> Result<Vec<u8>, HistoryRebaselineLifecycleError> {
    let mut file = open_request_file(path)?;
    let metadata = file
        .metadata()
        .map_err(|_| HistoryRebaselineLifecycleError::RequestFile)?;
    if !metadata.file_type().is_file() {
        return Err(HistoryRebaselineLifecycleError::RequestFile);
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(HistoryRebaselineLifecycleError::RequestFile);
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_REBASELINE_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| HistoryRebaselineLifecycleError::RequestFile)?;
    if bytes.is_empty() || bytes.len() > MAX_REBASELINE_REQUEST_BYTES as usize {
        return Err(HistoryRebaselineLifecycleError::RequestFile);
    }
    Ok(bytes)
}

fn open_request_file(path: &Path) -> Result<File, HistoryRebaselineLifecycleError> {
    // Descriptor-relative resolution refuses a symbolic link at every
    // component. `O_NOFOLLOW` alone would only have covered the last one, so an
    // ancestor swapped after any check could still redirect this open.
    SafeEntry::resolve(path)
        .map_err(|_| HistoryRebaselineLifecycleError::RequestFile)?
        .open_read()
        .map_err(|_| HistoryRebaselineLifecycleError::RequestFile)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[test]
    fn outcome_report_preserves_minimized_counts() {
        let report = outcome_report(
            "pkg-1".to_owned(),
            HistoryRebaselineOutcome {
                baseline_position: 4,
                verified_entity_count: 1,
                verified_record_count: 2,
                previous_coverage_baseline_position: 0,
                previous_unavailable_after_position: Some(1),
            },
        );
        assert_eq!(report.package_revision, "pkg-1");
        assert_eq!(report.baseline_position, 4);
        assert_eq!(report.verified_entity_count, 1);
        assert_eq!(report.verified_record_count, 2);
        assert_eq!(report.previous_coverage_baseline_position, 0);
        assert_eq!(report.previous_unavailable_after_position, Some(1));
    }

    #[test]
    fn rebaseline_request_file_carries_the_operator_reference_alone() {
        let parsed = parse_rebaseline_request_bytes(br#"{"operatorReference":"ops-ticket-1"}"#)
            .expect("complete request parses");
        assert_eq!(parsed.operator_reference, "ops-ticket-1");

        assert!(parse_rebaseline_request_bytes(br#"{"operatorReference":""}"#).is_err());
        assert!(parse_rebaseline_request_bytes(br#"{}"#).is_err());
        assert!(parse_rebaseline_request_bytes(
            br#"{
              "operatorReference":"ops-ticket-1",
              "entityId":"membership",
              "recordId":"018feaa0-68f9-4a45-b9e3-58436df07af7",
              "eraseThroughRevision":1
            }"#,
        )
        .is_err());
    }

    #[test]
    fn rebaseline_request_file_enforces_shared_operator_reference_grammar() {
        use crate::operator_reference_fixtures::{
            invalid_operator_references, max_valid_operator_reference,
        };

        const CANARY: &str = "rebaseline-cli-canary-4b2e";

        let max_valid = max_valid_operator_reference();
        let invalid_cases = invalid_operator_references(CANARY);
        let request_bytes = |operator_reference: &str| {
            serde_json::to_vec(&serde_json::json!({
                "operatorReference": operator_reference,
            }))
            .expect("request serializes")
        };
        let assert_refused = |invalid: &str, error: HistoryRebaselineLifecycleError| {
            assert!(
                matches!(error, HistoryRebaselineLifecycleError::RequestDocument),
                "{invalid:?}: {error:?}"
            );
            assert!(!format!("{error:?}").contains(CANARY), "{error:?}");
        };

        let parsed = parse_rebaseline_request_bytes(&request_bytes(&max_valid))
            .expect("64-char punctuation operator reference parses");
        assert_eq!(parsed.operator_reference, max_valid);

        for invalid in &invalid_cases {
            let Err(error) = parse_rebaseline_request_bytes(&request_bytes(invalid)) else {
                panic!("invalid operator reference was accepted: {invalid:?}");
            };
            assert_refused(invalid, error);
        }

        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            let fixture = crate::operator_reference_fixtures::RequestFileFixture::new();
            let run_with = |operator_reference: &str| {
                fixture.write_owner_only(&request_bytes(operator_reference));
                run(
                    crate::DEFAULT_POSTURE,
                    HistoryRebaselineLifecycleRequest {
                        runtime_config: &fixture.missing_config,
                        request_file: &fixture.request_file,
                    },
                )
            };

            assert!(matches!(
                run_with(&max_valid),
                Err(HistoryRebaselineLifecycleError::RuntimeConfig(_))
            ));
            for invalid in &invalid_cases {
                assert_refused(
                    invalid,
                    run_with(invalid)
                        .expect_err("invalid operator reference is refused before runtime config"),
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn rebaseline_request_file_refuses_symlink_after_open() {
        let root =
            std::env::temp_dir().join(format!("bregctl-history-rebaseline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).expect("test directory is created");
        let target = root.join("request.json");
        let link = root.join("request-link.json");
        std::fs::write(&target, br#"{"operatorReference":"ops-ticket-1"}"#)
            .expect("target request writes");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
            .expect("target permissions set");
        symlink(&target, &link).expect("symlink is created");

        assert!(matches!(
            read_owner_only_request_file(&link),
            Err(HistoryRebaselineLifecycleError::RequestFile)
        ));

        std::fs::remove_dir_all(&root).expect("test directory is removed");
    }
}
