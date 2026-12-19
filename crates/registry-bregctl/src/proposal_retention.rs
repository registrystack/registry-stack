// SPDX-License-Identifier: Apache-2.0

//! Proposal retention operator workflows.
//!
//! The CLI owns argument validation and rendering only. Live retention work is
//! delegated to Base Registry Engine so package, catalog, lock, audit, and SQL
//! boundaries stay in the product runtime.

use std::path::Path;

use registry_breg::proposal_retention::{
    AttachmentCleanup, ProposalDetailErasureScope, ProposalRetentionDryRun, ProposalRetentionErase,
    ProposalRetentionError, ProposalRetentionListPage, ProposalRetentionOperatorService,
    MAX_PROPOSAL_RETENTION_OPERATOR_PAGE_SIZE,
};
use registry_platform_config::PackageDigestMismatch;
use serde::Serialize;
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ProposalRetentionCliError {
    RuntimeConfig(registry_breg::runtime_config::RuntimeConfigError),
    Operator,
    ActiveDetailPinned,
    RetainMode,
    AttachmentStorageBindingMismatch,
    /// The erasure committed without its audit entry.
    ErasureUnaudited,
    /// Another session held the exclusive migration lock past the lock
    /// timeout.
    MigrationLockHeld,
    /// The configured active package does not match the runtime file's
    /// `package.expectedDigest` pin.
    PackagePinMismatch(PackageDigestMismatch),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProposalRetentionListOutcome {
    #[serde(flatten)]
    pub page: ProposalRetentionListPage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<crate::ToolDiagnostic>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProposalRetentionDryRunOutcome {
    #[serde(flatten)]
    pub dry_run: ProposalRetentionDryRun,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<crate::ToolDiagnostic>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProposalRetentionEraseOutcome {
    #[serde(flatten)]
    pub erase: ProposalRetentionErase,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<crate::ToolDiagnostic>,
}

pub(crate) fn list(
    posture: registry_platform_config::DeclaredPosture,
    runtime_config: &Path,
    action_id: Option<&str>,
    after_cursor: Option<&str>,
    limit: u16,
) -> Result<ProposalRetentionListOutcome, ProposalRetentionCliError> {
    if !runtime_config.is_absolute()
        || limit == 0
        || limit > MAX_PROPOSAL_RETENTION_OPERATOR_PAGE_SIZE
        || action_id.is_some_and(str::is_empty)
        || after_cursor.is_some_and(str::is_empty)
    {
        return Err(ProposalRetentionCliError::Operator);
    }
    let runtime = operator_runtime()?;
    let (page, diagnostics) = runtime.block_on(async {
        let (service, diagnostics) = load_service(runtime_config, posture).await?;
        let outcome = service
            .list(action_id, after_cursor, limit)
            .await
            .map_err(map_error)?;
        Ok((outcome, diagnostics))
    })?;
    Ok(ProposalRetentionListOutcome { page, diagnostics })
}

pub(crate) fn dry_run(
    posture: registry_platform_config::DeclaredPosture,
    runtime_config: &Path,
    action_id: &str,
    proposal_id: &str,
    submission_version: i64,
) -> Result<ProposalRetentionDryRunOutcome, ProposalRetentionCliError> {
    if !runtime_config.is_absolute() {
        return Err(ProposalRetentionCliError::Operator);
    }
    let scope = scope(action_id, proposal_id, submission_version)?;
    let runtime = operator_runtime()?;
    let (dry_run, diagnostics) = runtime.block_on(async {
        let (config, diagnostics) = load_config(runtime_config, posture)?;
        let outcome = ProposalRetentionOperatorService::dry_run_loaded_config(config, scope)
            .await
            .map_err(map_error)?;
        Ok((outcome, diagnostics))
    })?;
    Ok(ProposalRetentionDryRunOutcome {
        dry_run,
        diagnostics,
    })
}

pub(crate) fn erase(
    posture: registry_platform_config::DeclaredPosture,
    runtime_config: &Path,
    action_id: &str,
    proposal_id: &str,
    submission_version: i64,
) -> Result<ProposalRetentionEraseOutcome, ProposalRetentionCliError> {
    if !runtime_config.is_absolute() {
        return Err(ProposalRetentionCliError::Operator);
    }
    let scope = scope(action_id, proposal_id, submission_version)?;
    let runtime = operator_runtime()?;
    let (erase, diagnostics) = runtime.block_on(async {
        let (service, diagnostics) = load_service(runtime_config, posture).await?;
        let outcome = service.erase(scope).await.map_err(map_error)?;
        Ok((outcome, diagnostics))
    })?;
    Ok(ProposalRetentionEraseOutcome { erase, diagnostics })
}

pub(crate) fn cleanup_attachments(
    posture: registry_platform_config::DeclaredPosture,
    runtime_config: &Path,
) -> Result<(AttachmentCleanup, Vec<crate::ToolDiagnostic>), ProposalRetentionCliError> {
    if !runtime_config.is_absolute() {
        return Err(ProposalRetentionCliError::Operator);
    }
    operator_runtime()?.block_on(async {
        let (service, diagnostics) = load_service(runtime_config, posture).await?;
        let outcome = service.cleanup_attachments().await.map_err(map_error)?;
        Ok((outcome, diagnostics))
    })
}

fn load_config(
    path: &Path,
    posture: registry_platform_config::DeclaredPosture,
) -> Result<
    (
        registry_breg::runtime_config::RuntimeConfig,
        Vec<crate::ToolDiagnostic>,
    ),
    ProposalRetentionCliError,
> {
    let config =
        registry_breg::runtime_config::load_runtime_config(path, posture).map_err(|error| {
            if crate::is_posture_refusal(&error) {
                ProposalRetentionCliError::RuntimeConfig(error)
            } else {
                ProposalRetentionCliError::Operator
            }
        })?;
    let diagnostics = crate::runtime_posture_findings(config.posture_report().diagnostics(path));
    Ok((config, diagnostics))
}

async fn load_service(
    path: &Path,
    posture: registry_platform_config::DeclaredPosture,
) -> Result<(ProposalRetentionOperatorService, Vec<crate::ToolDiagnostic>), ProposalRetentionCliError>
{
    let (config, diagnostics) = load_config(path, posture)?;
    let service = ProposalRetentionOperatorService::from_loaded_config(config)
        .await
        .map_err(map_error)?;
    Ok((service, diagnostics))
}

fn scope<'a>(
    action_id: &'a str,
    proposal_id: &str,
    submission_version: i64,
) -> Result<ProposalDetailErasureScope<'a>, ProposalRetentionCliError> {
    if action_id.is_empty() || submission_version <= 0 {
        return Err(ProposalRetentionCliError::Operator);
    }
    let proposal_id =
        Uuid::parse_str(proposal_id).map_err(|_| ProposalRetentionCliError::Operator)?;
    Ok(ProposalDetailErasureScope {
        action_id,
        proposal_id,
        submission_version,
    })
}

fn map_error(error: ProposalRetentionError) -> ProposalRetentionCliError {
    match error {
        ProposalRetentionError::ActiveDetailPinned => ProposalRetentionCliError::ActiveDetailPinned,
        ProposalRetentionError::RetainMode => ProposalRetentionCliError::RetainMode,
        ProposalRetentionError::AttachmentStorageBindingMismatch => {
            ProposalRetentionCliError::AttachmentStorageBindingMismatch
        }
        ProposalRetentionError::ErasureUnaudited => ProposalRetentionCliError::ErasureUnaudited,
        ProposalRetentionError::MigrationLockHeld => ProposalRetentionCliError::MigrationLockHeld,
        ProposalRetentionError::PackagePinMismatch(mismatch) => {
            ProposalRetentionCliError::PackagePinMismatch(mismatch)
        }
        ProposalRetentionError::ActiveProposalRecoveryUnavailable(_)
        | ProposalRetentionError::BlockedEventDestinationUnavailable(_)
        | ProposalRetentionError::PostureMismatch { .. }
        | ProposalRetentionError::Unavailable => ProposalRetentionCliError::Operator,
    }
}

fn operator_runtime() -> Result<tokio::runtime::Runtime, ProposalRetentionCliError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ProposalRetentionCliError::Operator)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_json_names_a_block_and_a_carried_revision_and_omits_the_keys_otherwise() {
        use registry_breg::proposal_retention::ProposalRetentionListItem;
        let item = |id: &str, blocked_reason: Option<&str>, carried: Option<&str>| {
            ProposalRetentionListItem {
                action_id: "correct-name".to_owned(),
                proposal_id: id.to_owned(),
                submission_version: 1,
                proposal_state: "submitted".to_owned(),
                current: true,
                retention_mode: "retain",
                pinned: true,
                eligible_for_erasure: false,
                detail_erased: false,
                contract_fingerprint: None,
                effect_digest: None,
                blocked_reason: blocked_reason.map(str::to_owned),
                blocked_detail: blocked_reason.map(|_| "shape-changed".to_owned()),
                carried_action_revision: carried.map(str::to_owned),
            }
        };
        let outcome = ProposalRetentionListOutcome {
            page: ProposalRetentionListPage {
                proposals: vec![
                    item(
                        "00000000-0000-4000-8000-000000000001",
                        Some("package-changed"),
                        None,
                    ),
                    item(
                        "00000000-0000-4000-8000-000000000002",
                        None,
                        Some(&format!("sha256:{}", "c".repeat(64))),
                    ),
                ],
                next_cursor: None,
            },
            diagnostics: Vec::new(),
        };
        let json = serde_json::to_value(&outcome).unwrap();
        assert_eq!(json["proposals"][0]["blockedReason"], "package-changed");
        assert_eq!(json["proposals"][0]["blockedDetail"], "shape-changed");
        assert!(json["proposals"][1].get("blockedReason").is_none());
        assert!(json["proposals"][1].get("blockedDetail").is_none());
        assert_eq!(
            json["proposals"][1]["carriedActionRevision"],
            format!("sha256:{}", "c".repeat(64))
        );
        assert!(json["proposals"][0].get("carriedActionRevision").is_none());
    }

    #[test]
    fn an_unaudited_erasure_stays_distinct_from_a_refused_one() {
        assert_eq!(
            map_error(ProposalRetentionError::ErasureUnaudited),
            ProposalRetentionCliError::ErasureUnaudited
        );
    }

    #[test]
    fn a_held_migration_lock_stays_distinct_from_a_refused_operation() {
        assert_eq!(
            map_error(ProposalRetentionError::MigrationLockHeld),
            ProposalRetentionCliError::MigrationLockHeld
        );
    }

    #[test]
    fn attachment_binding_refusal_preserves_actionable_cli_error() {
        assert_eq!(
            map_error(ProposalRetentionError::AttachmentStorageBindingMismatch),
            ProposalRetentionCliError::AttachmentStorageBindingMismatch
        );
    }

    #[test]
    fn package_pin_mismatch_stays_distinct_from_generic_operator_refusal() {
        let mismatch = PackageDigestMismatch {
            expected: format!("sha256:{}", "0".repeat(64)),
            found: format!("sha256:{}", "1".repeat(64)),
        };
        assert_eq!(
            map_error(ProposalRetentionError::PackagePinMismatch(mismatch.clone())),
            ProposalRetentionCliError::PackagePinMismatch(mismatch)
        );
    }

    #[test]
    fn dry_run_preserves_posture_refusal_and_package_pin_mismatch_without_creating_audit_files() {
        let scratch = tempfile::tempdir().expect("tempdir creates");
        let root = scratch
            .path()
            .canonicalize()
            .expect("tempdir canonicalizes");
        let secrets_dir = root.join("secrets");
        std::fs::create_dir(&secrets_dir).expect("secrets dir creates");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&secrets_dir, std::fs::Permissions::from_mode(0o700))
                .expect("secrets dir mode sets");
        }
        let package_root = root.join("package");
        registry_breg::package::prepare_package(registry_breg::package::PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: "local-directory-0.1.0".to_owned(),
            schema_fingerprint: format!("sha256:{}", "1".repeat(64)),
            project: registry_breg::package::PackageSourceFile {
                path: "source/project.yaml".to_owned(),
                bytes: include_bytes!("../../../products/breg/examples/minimal/registry.yaml")
                    .to_vec(),
            },
            modules: Vec::new(),
            fixture_journeys: registry_breg::package::PackageSourceFile {
                path: registry_breg::package::FIXTURE_JOURNEYS_PATH.to_owned(),
                bytes: include_bytes!(
                    "../../../products/breg/examples/minimal/tests/journeys.yaml"
                )
                .to_vec(),
            },
            migration_plan: registry_breg::package::PackageMigrationPlanInput::InitialCompiledDdl,
        })
        .expect("minimal package prepares")
        .publish_to_directory(&package_root)
        .expect("minimal package publishes");

        let absent_audit_dir = root.join("absent-audit");
        let base_yaml =
            include_str!("../../../products/breg/examples/minimal/runtime.example.yaml")
                .replace(
                    "root: /var/lib/breg/secrets",
                    &format!("root: {}", secrets_dir.display()),
                )
                .replace(
                    "path: /var/log/breg/audit.jsonl",
                    &format!("path: {}", absent_audit_dir.join("audit.jsonl").display()),
                );

        let write_owner_only = |path: &Path, content: &str| {
            std::fs::write(path, content).expect("runtime config writes");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                    .expect("runtime config mode sets");
            }
        };

        let posture_path = root.join("development-posture-runtime.yaml");
        write_owner_only(
            &posture_path,
            &base_yaml
                .replace(
                    "  root: /var/lib/breg/package",
                    &format!("  root: {}", package_root.display()),
                )
                .replace(
                    "database:\n",
                    "database:\n  transport: private-network-plaintext\n",
                ),
        );

        let prod_posture = registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        };
        let posture_error = dry_run(
            prod_posture,
            &posture_path,
            "correct-name",
            "00000000-0000-4000-8000-000000000001",
            1,
        )
        .expect_err("development-only database transport must be refused in production posture");
        assert!(
            matches!(posture_error, ProposalRetentionCliError::RuntimeConfig(_)),
            "expected RuntimeConfig posture refusal"
        );
        assert!(!absent_audit_dir.exists());

        let dev_posture = registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        };
        let (_config, diagnostics) =
            load_config(&posture_path, dev_posture).expect("development posture config loads");
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "platform.posture.database-private-plaintext"),
            "development posture diagnostics must be preserved"
        );
        assert!(!absent_audit_dir.exists());

        let pinned_path = root.join("pinned-runtime.yaml");
        let pinned_digest = format!("sha256:{}", "0".repeat(64));
        write_owner_only(
            &pinned_path,
            &base_yaml.replace(
                "  root: /var/lib/breg/package",
                &format!(
                    "  root: {}\n  expectedDigest: {pinned_digest}",
                    package_root.display()
                ),
            ),
        );
        let pin_error = dry_run(
            prod_posture,
            &pinned_path,
            "correct-name",
            "00000000-0000-4000-8000-000000000001",
            1,
        )
        .expect_err("mismatched package pin must be refused on preview");
        assert!(
            matches!(pin_error, ProposalRetentionCliError::PackagePinMismatch(_)),
            "expected PackagePinMismatch"
        );
        assert!(!absent_audit_dir.exists());
    }
}
