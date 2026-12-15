// SPDX-License-Identifier: Apache-2.0
//! Operator lifecycle around a reviewed field-encryption backfill.
//!
//! Two commands use this module, both exposed as maintenance tooling. The
//! preflight loads the same predecessor and successor packages an apply would
//! bind and delegates every read to `registry_breg::field_encryption_backfill`
//! against the configured migration connection, changing nothing. The
//! erase-history command runs only after the flip's package is active: the
//! runtime configuration names that active package, and the engine path pins
//! it before any erasure. Both open only the configured migration connection
//! and report counts and authored identifiers, never field values.

use std::fs::File;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use registry_breg::audit::RegistryAudit;
use registry_breg::field_encryption_backfill::{
    erase_field_encryption_history_with_connection,
    preflight_field_encryption_backfill_with_connection, FieldEncryptionBackfillPreflightError,
    FieldEncryptionBackfillPreflightReport, FieldEncryptionBackfillPreflightRequest,
    FieldEncryptionBackfillTimeouts, FieldEncryptionHistoryErasureError,
    FieldEncryptionHistoryErasureOutcome, FieldEncryptionHistoryErasureRequest,
};
use registry_breg::migration::{
    operator_reference_is_well_formed, AppliedFieldEncryptionKeySource,
};
use registry_breg::migration_plan::ReviewedMigrationStepDescriptor;
use registry_breg::package::{load_package, PackageError};
use registry_breg::postgres::RegistryLockKey;
use registry_breg::runtime_config::{load_runtime_config, RuntimeConfigError};
use registry_platform_canonical_json::parse_json_strict;
use serde::{Deserialize, Serialize};

use crate::active_registry::{
    recorded_active_identity, recorded_identity_for_digest, ActiveRegistryError,
};
use crate::safe_path::SafeEntry;

const MAX_ERASE_REQUEST_BYTES: u64 = 16 * 1024;

#[derive(Debug)]
pub(crate) enum FieldEncryptionPreflightLifecycleError {
    RuntimeConfigPath,
    PackagePath,
    NoBackfillSteps,
    RuntimeConfig(RuntimeConfigError),
    PredecessorPackage(PackageError),
    ActiveRegistry(ActiveRegistryError),
    TargetPackage(PackageError),
    DatabaseConfiguration,
    TimeoutConfiguration,
    /// The configured field-encryption secret providers could not be built.
    FieldEncryptionConfiguration,
    Runtime,
    Preflight(FieldEncryptionBackfillPreflightError),
}

pub(crate) struct FieldEncryptionPreflightLifecycleRequest<'a> {
    pub runtime_config: &'a Path,
    pub package: &'a Path,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FieldEncryptionPreflightLifecycleOutcome {
    pub package_digest: String,
    #[serde(flatten)]
    pub report: FieldEncryptionBackfillPreflightReport,
}

pub(crate) fn run_preflight(
    posture: registry_platform_config::DeclaredPosture,
    request: FieldEncryptionPreflightLifecycleRequest<'_>,
) -> Result<FieldEncryptionPreflightLifecycleOutcome, FieldEncryptionPreflightLifecycleError> {
    if !request.runtime_config.is_absolute() {
        return Err(FieldEncryptionPreflightLifecycleError::RuntimeConfigPath);
    }
    if !request.package.is_absolute() {
        return Err(FieldEncryptionPreflightLifecycleError::PackagePath);
    }
    let config = load_runtime_config(request.runtime_config, posture)
        .map_err(FieldEncryptionPreflightLifecycleError::RuntimeConfig)?;
    // The counts are only meaningful against the state the apply would start
    // from, so bind the same predecessor an apply binds and let the engine pin
    // the database to it.
    let predecessor = config
        .load_active_predecessor_package()
        .map_err(FieldEncryptionPreflightLifecycleError::PredecessorPackage)?;
    let target = load_package(request.package, &config.package_load_context())
        .map_err(FieldEncryptionPreflightLifecycleError::TargetPackage)?;
    // Only the exact successor of the active package describes a backfill
    // from that state; any other package would report counts for an apply
    // the engine refuses.
    let manifest = target.manifest();
    if manifest.package_id != predecessor.package_id()
        || manifest.migration_plan.from_package_digest.as_deref()
            != Some(predecessor.package_digest())
    {
        return Err(FieldEncryptionPreflightLifecycleError::TargetPackage(
            PackageError::Binding,
        ));
    }
    let plan = target
        .reviewed_migration_plan()
        .ok_or(FieldEncryptionPreflightLifecycleError::NoBackfillSteps)?;
    if !plan.migrations().iter().any(|migration| {
        migration.steps.iter().any(|step| {
            matches!(
                step.descriptor,
                ReviewedMigrationStepDescriptor::FieldEncryptionBackfill { .. }
            )
        })
    }) {
        return Err(FieldEncryptionPreflightLifecycleError::NoBackfillSteps);
    }
    // A blind-index re-index re-derives digests from the stored envelopes, so
    // its scan opens the configured field-encryption key. A plan that only
    // seals plaintext reads no key material.
    let reindexes = plan.migrations().iter().any(|migration| {
        migration
            .steps
            .iter()
            .any(|step| step.descriptor.is_blind_index_reindex())
    });
    let field_encryption_provider = if reindexes {
        config.field_encryption().provider()
    } else {
        None
    };
    let field_encryption_secrets = field_encryption_provider
        .map(|_| config.secret_resolver())
        .transpose()
        .map_err(|_| FieldEncryptionPreflightLifecycleError::FieldEncryptionConfiguration)?;
    let connection = config
        .migration_database_connection_config()
        .map_err(|_| FieldEncryptionPreflightLifecycleError::DatabaseConfiguration)?;
    let timeouts = FieldEncryptionBackfillTimeouts::new(
        bounded_timeout(config.operational_timeouts().migration_lock)?,
        bounded_timeout(config.operational_timeouts().migration_statement)?,
    )
    .map_err(|_| FieldEncryptionPreflightLifecycleError::TimeoutConfiguration)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| FieldEncryptionPreflightLifecycleError::Runtime)?;
    let expected = recorded_identity_for_digest(
        &runtime,
        &config,
        &connection,
        predecessor.package_id(),
        predecessor.package_digest(),
    )
    .map_err(FieldEncryptionPreflightLifecycleError::ActiveRegistry)?;
    let report = runtime
        .block_on(preflight_field_encryption_backfill_with_connection(
            &connection,
            FieldEncryptionBackfillPreflightRequest {
                posture: config.posture(),
                expected: &expected,
                migration_role: config.database().roles().migration(),
                timeouts,
                registry: target.registry(),
                plan,
                predecessor_baseline: Some(predecessor.migration_baseline()),
                target_package_revision: target.package_digest(),
                field_encryption: field_encryption_provider
                    .zip(field_encryption_secrets.as_ref())
                    .map(|(provider, secrets)| {
                        AppliedFieldEncryptionKeySource::new(provider, secrets)
                    }),
            },
        ))
        .map_err(FieldEncryptionPreflightLifecycleError::Preflight)?;
    Ok(FieldEncryptionPreflightLifecycleOutcome {
        package_digest: target.package_digest().to_owned(),
        report,
    })
}

#[derive(Debug)]
pub(crate) enum FieldEncryptionEraseHistoryLifecycleError {
    RuntimeConfigPath,
    /// The companion audit destination could not be opened.
    Audit,
    RequestFile,
    RequestDocument,
    RuntimeConfig(RuntimeConfigError),
    ActivePackage(PackageError),
    ActiveRegistry(ActiveRegistryError),
    DatabaseConfiguration,
    TimeoutConfiguration,
    Runtime,
    Erase(FieldEncryptionHistoryErasureError),
}

pub(crate) struct FieldEncryptionEraseHistoryLifecycleRequest<'a> {
    pub runtime_config: &'a Path,
    pub request_file: &'a Path,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FieldEncryptionEraseHistoryLifecycleOutcome {
    pub package_digest: String,
    #[serde(flatten)]
    pub outcome: FieldEncryptionHistoryErasureOutcome,
}

pub(crate) fn run_erase_history(
    posture: registry_platform_config::DeclaredPosture,
    request: FieldEncryptionEraseHistoryLifecycleRequest<'_>,
) -> Result<FieldEncryptionEraseHistoryLifecycleOutcome, FieldEncryptionEraseHistoryLifecycleError>
{
    if !request.runtime_config.is_absolute() {
        return Err(FieldEncryptionEraseHistoryLifecycleError::RuntimeConfigPath);
    }
    let erase = load_erase_request(request.request_file)?;
    let config = load_runtime_config(request.runtime_config, posture)
        .map_err(FieldEncryptionEraseHistoryLifecycleError::RuntimeConfig)?;
    let package = config
        .load_active_package()
        .map_err(FieldEncryptionEraseHistoryLifecycleError::ActivePackage)?;
    let migration_connection = config
        .migration_database_connection_config()
        .map_err(|_| FieldEncryptionEraseHistoryLifecycleError::DatabaseConfiguration)?;
    config
        .audit_profile()
        .map_err(FieldEncryptionEraseHistoryLifecycleError::RuntimeConfig)?;
    let lock_key = RegistryLockKey::derive(&package.manifest().package_id)
        .map_err(|_| FieldEncryptionEraseHistoryLifecycleError::DatabaseConfiguration)?
        .for_posture(config.posture());
    let timeouts = FieldEncryptionBackfillTimeouts::new(
        bounded_erase_timeout(config.operational_timeouts().migration_lock)?,
        bounded_erase_timeout(config.operational_timeouts().migration_statement)?,
    )
    .map_err(|_| FieldEncryptionEraseHistoryLifecycleError::TimeoutConfiguration)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| FieldEncryptionEraseHistoryLifecycleError::Runtime)?;
    let expected = recorded_active_identity(&runtime, &config, &migration_connection, &package)
        .map_err(FieldEncryptionEraseHistoryLifecycleError::ActiveRegistry)?;
    let audit = runtime
        .block_on(RegistryAudit::open_companion(&config))
        .map_err(|_| FieldEncryptionEraseHistoryLifecycleError::Audit)?;
    let outcome = runtime
        .block_on(erase_field_encryption_history_with_connection(
            &migration_connection,
            FieldEncryptionHistoryErasureRequest {
                expected: &expected,
                migration_role: config.database().roles().migration(),
                lock_key,
                timeouts,
                audit: &audit,
                operator_reference: &erase.operator_reference,
                reason: &erase.reason,
                registry: package.registry(),
            },
        ))
        .map_err(FieldEncryptionEraseHistoryLifecycleError::Erase)?;
    Ok(FieldEncryptionEraseHistoryLifecycleOutcome {
        package_digest: expected.package_digest,
        outcome,
    })
}

fn bounded_timeout(timeout: Duration) -> Result<Duration, FieldEncryptionPreflightLifecycleError> {
    if timeout.is_zero() || timeout > Duration::from_secs(60 * 60) {
        return Err(FieldEncryptionPreflightLifecycleError::TimeoutConfiguration);
    }
    Ok(timeout)
}

fn bounded_erase_timeout(
    timeout: Duration,
) -> Result<Duration, FieldEncryptionEraseHistoryLifecycleError> {
    if timeout.is_zero() || timeout > Duration::from_secs(60 * 60) {
        return Err(FieldEncryptionEraseHistoryLifecycleError::TimeoutConfiguration);
    }
    Ok(timeout)
}

/// The erase-history request carries the operator reference and the reason,
/// and nothing else: its scope is the recorded erase-and-rebaseline flips
/// themselves, so a document naming records or fields is refused rather than
/// reinterpreted.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawFieldEncryptionEraseRequest {
    operator_reference: String,
    reason: String,
}

fn load_erase_request(
    path: &Path,
) -> Result<RawFieldEncryptionEraseRequest, FieldEncryptionEraseHistoryLifecycleError> {
    if !path.is_absolute() {
        return Err(FieldEncryptionEraseHistoryLifecycleError::RequestFile);
    }
    let bytes = read_owner_only_request_file(path)?;
    parse_erase_request_bytes(&bytes)
}

fn parse_erase_request_bytes(
    bytes: &[u8],
) -> Result<RawFieldEncryptionEraseRequest, FieldEncryptionEraseHistoryLifecycleError> {
    let value: serde_json::Value = parse_json_strict(bytes)
        .map_err(|_| FieldEncryptionEraseHistoryLifecycleError::RequestDocument)?;
    let request: RawFieldEncryptionEraseRequest = serde_json::from_value(value)
        .map_err(|_| FieldEncryptionEraseHistoryLifecycleError::RequestDocument)?;
    if !operator_reference_is_well_formed(&request.operator_reference) || request.reason.is_empty()
    {
        return Err(FieldEncryptionEraseHistoryLifecycleError::RequestDocument);
    }
    Ok(request)
}

fn read_owner_only_request_file(
    path: &Path,
) -> Result<Vec<u8>, FieldEncryptionEraseHistoryLifecycleError> {
    let mut file = open_request_file(path)?;
    let metadata = file
        .metadata()
        .map_err(|_| FieldEncryptionEraseHistoryLifecycleError::RequestFile)?;
    if !metadata.file_type().is_file() {
        return Err(FieldEncryptionEraseHistoryLifecycleError::RequestFile);
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(FieldEncryptionEraseHistoryLifecycleError::RequestFile);
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_ERASE_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| FieldEncryptionEraseHistoryLifecycleError::RequestFile)?;
    if bytes.is_empty() || bytes.len() > MAX_ERASE_REQUEST_BYTES as usize {
        return Err(FieldEncryptionEraseHistoryLifecycleError::RequestFile);
    }
    Ok(bytes)
}

fn open_request_file(path: &Path) -> Result<File, FieldEncryptionEraseHistoryLifecycleError> {
    // Descriptor-relative resolution refuses a symbolic link at every
    // component. `O_NOFOLLOW` alone would only have covered the last one, so an
    // ancestor swapped after any check could still redirect this open.
    SafeEntry::resolve(path)
        .map_err(|_| FieldEncryptionEraseHistoryLifecycleError::RequestFile)?
        .open_read()
        .map_err(|_| FieldEncryptionEraseHistoryLifecycleError::RequestFile)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[test]
    fn erase_request_file_carries_the_operator_reference_and_reason_alone() {
        let parsed = parse_erase_request_bytes(
            br#"{"operatorReference":"ops-ticket-1","reason":"flip declared erase-and-rebaseline"}"#,
        )
        .expect("complete request parses");
        assert_eq!(parsed.operator_reference, "ops-ticket-1");
        assert_eq!(parsed.reason, "flip declared erase-and-rebaseline");

        assert!(parse_erase_request_bytes(br#"{"operatorReference":""}"#).is_err());
        assert!(
            parse_erase_request_bytes(br#"{"operatorReference":"ops-ticket-1","reason":""}"#)
                .is_err()
        );
        assert!(parse_erase_request_bytes(br#"{}"#).is_err());
        assert!(parse_erase_request_bytes(
            br#"{
              "operatorReference":"ops-ticket-1",
              "reason":"retention request",
              "entityId":"membership",
              "recordId":"018feaa0-68f9-4a45-b9e3-58436df07af7"
            }"#,
        )
        .is_err());
    }

    #[test]
    fn erase_request_file_enforces_shared_operator_reference_grammar() {
        use crate::operator_reference_fixtures::{
            invalid_operator_references, max_valid_operator_reference,
        };

        const CANARY: &str = "field-enc-cli-canary-6c4d";
        const FREE_TEXT_REASON: &str = "erase pre-flip plaintext history; ticket #42 with free text and more than 64 bytes of context";
        assert!(FREE_TEXT_REASON.len() > 64);

        let max_valid = max_valid_operator_reference();
        let invalid_cases = invalid_operator_references(CANARY);
        let request_bytes = |operator_reference: &str| {
            serde_json::to_vec(&serde_json::json!({
                "operatorReference": operator_reference,
                "reason": FREE_TEXT_REASON,
            }))
            .expect("request serializes")
        };
        let assert_refused = |invalid: &str, error: FieldEncryptionEraseHistoryLifecycleError| {
            assert!(
                matches!(
                    error,
                    FieldEncryptionEraseHistoryLifecycleError::RequestDocument
                ),
                "{invalid:?}: {error:?}"
            );
            assert!(!format!("{error:?}").contains(CANARY), "{error:?}");
        };

        let parsed = parse_erase_request_bytes(&request_bytes(&max_valid))
            .expect("64-char punctuation operator reference and free-text reason parse");
        assert_eq!(parsed.operator_reference, max_valid);
        assert_eq!(parsed.reason, FREE_TEXT_REASON);

        for invalid in &invalid_cases {
            let Err(error) = parse_erase_request_bytes(&request_bytes(invalid)) else {
                panic!("invalid operator reference was accepted: {invalid:?}");
            };
            assert_refused(invalid, error);
        }

        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            let fixture = crate::operator_reference_fixtures::RequestFileFixture::new();
            let run_with = |operator_reference: &str| {
                fixture.write_owner_only(&request_bytes(operator_reference));
                run_erase_history(
                    crate::DEFAULT_POSTURE,
                    FieldEncryptionEraseHistoryLifecycleRequest {
                        runtime_config: &fixture.missing_config,
                        request_file: &fixture.request_file,
                    },
                )
            };

            assert!(matches!(
                run_with(&max_valid),
                Err(FieldEncryptionEraseHistoryLifecycleError::RuntimeConfig(_))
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
    fn erase_request_file_refuses_symlink_after_open() {
        let root = std::env::temp_dir().join(format!(
            "bregctl-field-encryption-erase-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).expect("test directory is created");
        let target = root.join("request.json");
        let link = root.join("request-link.json");
        std::fs::write(
            &target,
            br#"{"operatorReference":"ops-ticket-1","reason":"retention request"}"#,
        )
        .expect("target request writes");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
            .expect("target permissions set");
        symlink(&target, &link).expect("symlink is created");

        assert!(matches!(
            read_owner_only_request_file(&link),
            Err(FieldEncryptionEraseHistoryLifecycleError::RequestFile)
        ));

        std::fs::remove_dir_all(&root).expect("test directory is removed");
    }
}
