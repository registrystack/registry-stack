// SPDX-License-Identifier: Apache-2.0
//! Operator lifecycle for one bounded retained-history erasure.
//!
//! The command using this module should be exposed as maintenance tooling. It
//! opens only the configured migration connection, verifies the active package
//! binding from the runtime configuration, and delegates preview and database
//! mutation to `registry_breg::history_erasure`.

use std::fs::File;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use registry_breg::audit::RegistryAudit;
use registry_breg::history_erasure::{
    erase_record_history_with_connection, preview_record_history_with_connection,
    HistoryErasureError, HistoryErasureOutcome, HistoryErasureRequest, HistoryErasureTimeouts,
    RecordHistoryErasureTarget,
};
use registry_breg::migration::operator_reference_is_well_formed;
use registry_breg::package::PackageError;
use registry_breg::postgres::{ExpectedRegistryIdentity, RegistryLockKey};
use registry_breg::runtime_config::{load_runtime_config, RuntimeConfig, RuntimeConfigError};
use registry_platform_canonical_json::parse_json_strict;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::active_registry::{recorded_active_identity, ActiveRegistryError};
use crate::safe_path::SafeEntry;

const MAX_ERASURE_REQUEST_BYTES: u64 = 16 * 1024;

#[derive(Debug)]
pub(crate) enum HistoryErasureLifecycleError {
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
    Target,
    Runtime,
    Erasure(HistoryErasureError),
}

pub(crate) struct HistoryErasureLifecycleRequest<'a> {
    pub runtime_config: &'a Path,
    pub request_file: &'a Path,
    pub apply: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HistoryErasureLifecycleOutcome {
    pub package_revision: String,
    pub coverage_ready: bool,
    pub unavailable_after_position: Option<i64>,
    pub affected_commit_count: u64,
    pub erased_revision_count: u64,
    pub erased_commit_member_count: u64,
    pub scrubbed_change_context_count: u64,
    pub scrubbed_outbox_payload_count: u64,
    pub scrubbed_cached_response_count: u64,
    pub scrubbed_ingestion_receipt_count: u64,
    pub scrubbed_proposal_target_count: u64,
    pub scrubbed_proposal_submission_count: u64,
    pub removed_descriptor_count: u64,
    pub erased_file_reference_count: u64,
    pub kept_file_reference_count: u64,
    pub removed_proposal_link_count: u64,
}

pub(crate) fn run(
    posture: registry_platform_config::DeclaredPosture,
    request: HistoryErasureLifecycleRequest<'_>,
) -> Result<HistoryErasureLifecycleOutcome, HistoryErasureLifecycleError> {
    if !request.runtime_config.is_absolute() {
        return Err(HistoryErasureLifecycleError::RuntimeConfigPath);
    }
    let erasure = load_erasure_request(request.request_file)?;
    let record_id =
        Uuid::parse_str(&erasure.record_id).map_err(|_| HistoryErasureLifecycleError::Target)?;
    let config = load_runtime_config(request.runtime_config, posture)
        .map_err(HistoryErasureLifecycleError::RuntimeConfig)?;
    let package = config
        .load_active_package()
        .map_err(HistoryErasureLifecycleError::Package)?;
    let target = RecordHistoryErasureTarget::new(
        &erasure.entity_id,
        record_id,
        erasure.erase_through_revision,
    )
    .with_erase_files(package.registry(), &erasure.erase_files)
    .map_err(HistoryErasureLifecycleError::Erasure)?;
    let migration_connection = config
        .migration_database_connection_config()
        .map_err(|_| HistoryErasureLifecycleError::DatabaseConfiguration)?;
    let audit_profile = config
        .audit_profile()
        .map_err(HistoryErasureLifecycleError::RuntimeConfig)?;
    let lock_key = RegistryLockKey::derive(&package.manifest().package_id)
        .map_err(|_| HistoryErasureLifecycleError::DatabaseConfiguration)?
        .for_posture(config.posture());
    let timeouts = HistoryErasureTimeouts::new(
        bounded_timeout(config.operational_timeouts().migration_lock)?,
        bounded_timeout(config.operational_timeouts().migration_statement)?,
    )
    .map_err(|_| HistoryErasureLifecycleError::TimeoutConfiguration)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| HistoryErasureLifecycleError::Runtime)?;
    let expected = recorded_active_identity(&runtime, &config, &migration_connection, &package)
        .map_err(HistoryErasureLifecycleError::ActiveRegistry)?;
    let outcome = if request.apply {
        let audit = runtime
            .block_on(RegistryAudit::open_companion(&config))
            .map_err(|_| HistoryErasureLifecycleError::Audit)?;
        runtime.block_on(erase_record_history_with_connection(
            &migration_connection,
            erasure_request(
                &expected, &config, lock_key, timeouts, &erasure, target, &audit,
            ),
        ))
    } else {
        runtime.block_on(preview_record_history_with_connection(
            &migration_connection,
            erasure_request(
                &expected,
                &config,
                lock_key,
                timeouts,
                &erasure,
                target,
                &audit_profile,
            ),
        ))
    }
    .map_err(HistoryErasureLifecycleError::Erasure)?;
    Ok(outcome_report(expected.package_digest, outcome))
}

fn erasure_request<'a, A>(
    expected: &'a ExpectedRegistryIdentity,
    config: &'a RuntimeConfig,
    lock_key: RegistryLockKey,
    timeouts: HistoryErasureTimeouts,
    erasure: &'a RawHistoryErasureRequest,
    target: RecordHistoryErasureTarget<'a>,
    audit: &'a A,
) -> HistoryErasureRequest<'a, A> {
    HistoryErasureRequest {
        expected,
        migration_role: config.database().roles().migration(),
        lock_key,
        timeouts,
        audit,
        operator_reference: &erasure.operator_reference,
        reason: &erasure.reason,
        target,
    }
}

fn outcome_report(
    package_revision: String,
    outcome: HistoryErasureOutcome,
) -> HistoryErasureLifecycleOutcome {
    HistoryErasureLifecycleOutcome {
        package_revision,
        coverage_ready: outcome.coverage_ready,
        unavailable_after_position: outcome.unavailable_after_position,
        affected_commit_count: outcome.affected_commit_count,
        erased_revision_count: outcome.erased_revision_count,
        erased_commit_member_count: outcome.erased_commit_member_count,
        scrubbed_change_context_count: outcome.scrubbed_change_context_count,
        scrubbed_outbox_payload_count: outcome.scrubbed_outbox_payload_count,
        scrubbed_cached_response_count: outcome.scrubbed_cached_response_count,
        scrubbed_ingestion_receipt_count: outcome.scrubbed_ingestion_receipt_count,
        scrubbed_proposal_target_count: outcome.scrubbed_proposal_target_count,
        scrubbed_proposal_submission_count: outcome.scrubbed_proposal_submission_count,
        removed_descriptor_count: outcome.removed_descriptor_count,
        erased_file_reference_count: outcome.erased_file_reference_count,
        kept_file_reference_count: outcome.kept_file_reference_count,
        removed_proposal_link_count: outcome.removed_proposal_link_count,
    }
}

fn bounded_timeout(timeout: Duration) -> Result<Duration, HistoryErasureLifecycleError> {
    if timeout.is_zero() || timeout > Duration::from_secs(60 * 60) {
        return Err(HistoryErasureLifecycleError::TimeoutConfiguration);
    }
    Ok(timeout)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawHistoryErasureRequest {
    #[serde(rename = "recordType")]
    entity_id: String,
    record_id: String,
    erase_through_revision: i64,
    #[serde(default)]
    erase_files: Vec<String>,
    operator_reference: String,
    reason: String,
}

fn load_erasure_request(
    path: &Path,
) -> Result<RawHistoryErasureRequest, HistoryErasureLifecycleError> {
    if !path.is_absolute() {
        return Err(HistoryErasureLifecycleError::RequestFile);
    }
    let bytes = read_owner_only_request_file(path)?;
    parse_erasure_request_bytes(&bytes)
}

fn parse_erasure_request_bytes(
    bytes: &[u8],
) -> Result<RawHistoryErasureRequest, HistoryErasureLifecycleError> {
    let value: serde_json::Value =
        parse_json_strict(bytes).map_err(|_| HistoryErasureLifecycleError::RequestDocument)?;
    let request: RawHistoryErasureRequest =
        serde_json::from_value(value).map_err(|_| HistoryErasureLifecycleError::RequestDocument)?;
    if request.entity_id.is_empty()
        || request.record_id.is_empty()
        || request.erase_through_revision <= 0
        || !operator_reference_is_well_formed(&request.operator_reference)
        || request.reason.is_empty()
    {
        return Err(HistoryErasureLifecycleError::RequestDocument);
    }
    Ok(request)
}

fn read_owner_only_request_file(path: &Path) -> Result<Vec<u8>, HistoryErasureLifecycleError> {
    let mut file = open_request_file(path)?;
    let metadata = file
        .metadata()
        .map_err(|_| HistoryErasureLifecycleError::RequestFile)?;
    if !metadata.file_type().is_file() {
        return Err(HistoryErasureLifecycleError::RequestFile);
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(HistoryErasureLifecycleError::RequestFile);
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_ERASURE_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| HistoryErasureLifecycleError::RequestFile)?;
    if bytes.is_empty() || bytes.len() > MAX_ERASURE_REQUEST_BYTES as usize {
        return Err(HistoryErasureLifecycleError::RequestFile);
    }
    Ok(bytes)
}

fn open_request_file(path: &Path) -> Result<File, HistoryErasureLifecycleError> {
    // Descriptor-relative resolution refuses a symbolic link at every
    // component. `O_NOFOLLOW` alone would only have covered the last one, so an
    // ancestor swapped after any check could still redirect this open.
    SafeEntry::resolve(path)
        .map_err(|_| HistoryErasureLifecycleError::RequestFile)?
        .open_read()
        .map_err(|_| HistoryErasureLifecycleError::RequestFile)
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
            HistoryErasureOutcome {
                coverage_ready: true,
                unavailable_after_position: Some(3),
                affected_commit_count: 2,
                erased_revision_count: 2,
                erased_commit_member_count: 2,
                scrubbed_change_context_count: 1,
                scrubbed_outbox_payload_count: 1,
                scrubbed_cached_response_count: 1,
                scrubbed_ingestion_receipt_count: 1,
                scrubbed_proposal_target_count: 2,
                scrubbed_proposal_submission_count: 1,
                removed_descriptor_count: 0,
                erased_file_reference_count: 1,
                kept_file_reference_count: 2,
                removed_proposal_link_count: 3,
            },
        );
        assert_eq!(report.package_revision, "pkg-1");
        assert!(report.coverage_ready);
        assert_eq!(report.unavailable_after_position, Some(3));
        assert_eq!(report.affected_commit_count, 2);
        assert_eq!(report.scrubbed_change_context_count, 1);
        assert_eq!(report.scrubbed_cached_response_count, 1);
        assert_eq!(report.scrubbed_ingestion_receipt_count, 1);
        assert_eq!(report.scrubbed_proposal_target_count, 2);
        assert_eq!(report.scrubbed_proposal_submission_count, 1);
        assert_eq!(report.erased_file_reference_count, 1);
        assert_eq!(report.kept_file_reference_count, 2);
        assert_eq!(report.removed_proposal_link_count, 3);
    }

    #[test]
    fn erasure_request_file_is_strict_and_complete() {
        let parsed = parse_erasure_request_bytes(
            br#"{
              "recordType":"membership",
              "recordId":"018feaa0-68f9-4a45-b9e3-58436df07af7",
              "eraseThroughRevision":1,
              "operatorReference":"ops-ticket-1",
              "reason":"retention request"
            }"#,
        )
        .expect("complete request parses");
        assert_eq!(parsed.entity_id, "membership");
        assert_eq!(parsed.erase_through_revision, 1);
        assert!(parsed.erase_files.is_empty());
        let selected = parse_erasure_request_bytes(
            br#"{
            "recordType":"membership",
            "recordId":"018feaa0-68f9-4a45-b9e3-58436df07af7",
            "eraseThroughRevision":1, "eraseFiles":["evidence"],
            "operatorReference":"ops-ticket-1", "reason":"retention request"
        }"#,
        )
        .expect("explicit file selection parses");
        assert_eq!(selected.erase_files, ["evidence"]);

        let valid = serde_json::json!({
            "recordType": "membership",
            "recordId": "018feaa0-68f9-4a45-b9e3-58436df07af7",
            "eraseThroughRevision": 1,
            "operatorReference": "ops-ticket-1",
            "reason": "retention request"
        });
        for mutate in [
            |request: &mut serde_json::Value| request["eraseFiles"] = serde_json::Value::Null,
            |request: &mut serde_json::Value| request["eraseFiles"] = serde_json::json!("evidence"),
            |request: &mut serde_json::Value| request["eraseFiles"] = serde_json::json!([1]),
            |request: &mut serde_json::Value| request["extra"] = serde_json::json!("refused"),
            |request: &mut serde_json::Value| request["recordType"] = serde_json::json!(""),
            |request: &mut serde_json::Value| request["recordType"] = serde_json::Value::Null,
            |request: &mut serde_json::Value| {
                let record_type = request
                    .as_object_mut()
                    .unwrap()
                    .remove("recordType")
                    .unwrap();
                request["entityId"] = record_type;
            },
        ] {
            let mut request = valid.clone();
            mutate(&mut request);
            assert!(parse_erasure_request_bytes(&serde_json::to_vec(&request).unwrap()).is_err());
        }
    }

    #[test]
    fn erasure_request_file_enforces_shared_operator_reference_grammar() {
        use crate::operator_reference_fixtures::{
            invalid_operator_references, max_valid_operator_reference,
        };

        const CANARY: &str = "erasure-cli-canary-3a1f";
        const FREE_TEXT_REASON: &str = "approved retention request; ticket #42 with free text and more than 64 bytes of context";
        assert!(FREE_TEXT_REASON.len() > 64);

        let max_valid = max_valid_operator_reference();
        let invalid_cases = invalid_operator_references(CANARY);
        let request_bytes = |operator_reference: &str| {
            serde_json::to_vec(&serde_json::json!({
                "recordType": "membership",
                "recordId": "018feaa0-68f9-4a45-b9e3-58436df07af7",
                "eraseThroughRevision": 1,
                "operatorReference": operator_reference,
                "reason": FREE_TEXT_REASON,
            }))
            .expect("request serializes")
        };
        let assert_refused = |invalid: &str, error: HistoryErasureLifecycleError| {
            assert!(
                matches!(error, HistoryErasureLifecycleError::RequestDocument),
                "{invalid:?}: {error:?}"
            );
            assert!(!format!("{error:?}").contains(CANARY), "{error:?}");
        };

        let parsed = parse_erasure_request_bytes(&request_bytes(&max_valid))
            .expect("64-char punctuation operator reference and free-text reason parse");
        assert_eq!(parsed.operator_reference, max_valid);
        assert_eq!(parsed.reason, FREE_TEXT_REASON);

        for invalid in &invalid_cases {
            let Err(error) = parse_erasure_request_bytes(&request_bytes(invalid)) else {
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
                    HistoryErasureLifecycleRequest {
                        runtime_config: &fixture.missing_config,
                        request_file: &fixture.request_file,
                        apply: false,
                    },
                )
            };

            assert!(matches!(
                run_with(&max_valid),
                Err(HistoryErasureLifecycleError::RuntimeConfig(_))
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
    fn erasure_request_file_refuses_symlink_after_open() {
        let root =
            std::env::temp_dir().join(format!("bregctl-history-erasure-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).expect("test directory is created");
        let target = root.join("request.json");
        let link = root.join("request-link.json");
        std::fs::write(
            &target,
            br#"{
              "recordType":"membership",
              "recordId":"018feaa0-68f9-4a45-b9e3-58436df07af7",
              "eraseThroughRevision":1,
              "operatorReference":"ops-ticket-1",
              "reason":"retention request"
            }"#,
        )
        .expect("target request writes");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
            .expect("target permissions set");
        symlink(&target, &link).expect("symlink is created");

        assert!(matches!(
            read_owner_only_request_file(&link),
            Err(HistoryErasureLifecycleError::RequestFile)
        ));

        std::fs::remove_dir_all(&root).expect("test directory is removed");
    }

    /// Deterministic ancestor-swap regression for the request file input this
    /// module owns.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    mod ancestor_swap {
        use super::*;
        use crate::safe_path::race_fixture::race_tree;

        #[test]
        fn a_request_file_read_after_an_ancestor_swap_reads_only_the_named_file() {
            let tree = race_tree();
            let named = tree.named("request.json");
            std::fs::write(&named, b"genuine").unwrap();
            std::fs::write(tree.outside("request.json"), b"decoy").unwrap();

            let guard = tree.arm();
            let mut file = open_request_file(&named).unwrap();
            drop(guard);
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();

            assert_eq!(bytes, b"genuine");
            // The window is real: the same pathname now reaches the tree the
            // operator never named.
            assert_eq!(std::fs::read(&named).unwrap(), b"decoy");
        }
    }
}
