// SPDX-License-Identifier: Apache-2.0
//! Base Registry Engine configured startup dependency verification.

use std::path::Path;

use registry_breg::package::PackageError;
use registry_breg::postgres::DatabaseConnectionCause;
use registry_breg::startup::{CheckedStartup, StartupError, StartupInputs};
use registry_breg::{Diagnostic, DiagnosticSeverity, RelatedDiagnostic};

/// The startup dependencies `prepare()` checks, in the order it checks them.
/// Doctor only reports success once every one of these has passed, so this is
/// what the passing report counts and names, one line per dependency.
pub(crate) const CHECKED_DEPENDENCIES: [&str; 10] = [
    "runtimeConfig",
    "package",
    "database",
    "audit",
    "cursor",
    "authentication.oidc",
    "destinations.hooks",
    "reviewBindings",
    "authentication",
    "fieldEncryption",
];

/// A doctor run that refused: its diagnostics, and whether the runtime
/// configuration file itself was refused rather than a dependency it names.
pub(crate) struct DoctorRefusal {
    pub(crate) diagnostics: Vec<Diagnostic>,
    pub(crate) runtime_configuration: bool,
}

/// The dependencies and refresh timings verified by a passing doctor check.
pub(crate) struct DoctorSuccess {
    pub(crate) checked: CheckedStartup,
    pub(crate) diagnostics: Vec<registry_platform_yaml::Diagnostic>,
    pub(crate) external_refresh_timings: Vec<registry_breg::runtime_config::ExternalRefreshTiming>,
}

/// Run the startup dependency check without binding a listener, keeping only
/// the PostgreSQL baseline advisories and the role mode it decided. It verifies the dependencies
/// preparation opens and intentionally owns no parallel readiness logic; the
/// audit destination is checked as writable rather than opened, so doctor runs
/// beside a serving process that holds it.
pub(crate) fn run(
    posture: registry_platform_config::DeclaredPosture,
    runtime_config: &Path,
) -> Result<DoctorSuccess, DoctorRefusal> {
    if !runtime_config.is_absolute() {
        return Err(DoctorRefusal {
            diagnostics: vec![diagnostic(
                "startup.runtime-config.path-invalid",
                "runtimeConfig",
                "the runtime configuration path must be absolute",
            )],
            runtime_configuration: true,
        });
    }

    let inputs = StartupInputs::load(runtime_config, posture).map_err(startup_refusal)?;
    let config = inputs.config();
    let registry = inputs.package().registry();
    let mut diagnostics = config.posture_report().diagnostics(runtime_config);
    diagnostics.extend(config.hook_destination_diagnostics());
    let plan_diagnostics = config.external_refresh_diagnostics(registry);
    let external_refresh_timings = config.external_refresh_timings(registry);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| DoctorRefusal {
            diagnostics: vec![diagnostic(
                "startup.runtime.unavailable",
                "runtime",
                "the startup preparation runtime is unavailable",
            )],
            runtime_configuration: false,
        })?;
    let mut recorded_posture = None;
    let checked = runtime.block_on(inputs.check_observing_posture(&mut recorded_posture));
    if let Some(recorded) = recorded_posture.filter(|recorded| *recorded != posture.posture) {
        diagnostics.push(crate::activation_posture_finding(recorded));
    }
    let checked = match checked {
        Ok(checked) => checked,
        Err(error) => {
            let mut refusal = startup_refusal(error);
            refusal
                .diagnostics
                .extend(diagnostics.into_iter().map(runtime_diagnostic));
            return Err(refusal);
        }
    };
    if !plan_diagnostics.is_empty() {
        return Err(DoctorRefusal {
            diagnostics: plan_diagnostics
                .into_iter()
                .chain(diagnostics)
                .map(runtime_diagnostic)
                .collect(),
            runtime_configuration: true,
        });
    }
    Ok(DoctorSuccess {
        checked,
        diagnostics,
        external_refresh_timings,
    })
}

/// Preserve the runtime check's safe field diagnosis in doctor's compiler
/// diagnostic envelope. The compiler envelope has no separate suggested
/// action member, so keep that fixed recovery sentence in the message.
fn runtime_diagnostic(diagnostic: registry_platform_yaml::Diagnostic) -> Diagnostic {
    let severity = match diagnostic.severity {
        registry_platform_yaml::Severity::Error => DiagnosticSeverity::Error,
        registry_platform_yaml::Severity::Warning => DiagnosticSeverity::Finding,
    };
    let message = format!(
        "{}; {}",
        diagnostic.message.trim_end_matches('.'),
        diagnostic.suggested_action
    );
    Diagnostic {
        severity,
        code: diagnostic.code,
        path: diagnostic.path,
        message,
        related: diagnostic
            .related
            .into_iter()
            .map(|related| RelatedDiagnostic {
                path: related.path,
                message: related.message,
            })
            .collect(),
    }
}

/// A refused runtime file reports every reader diagnostic, or the one rule
/// the runtime decides itself, unchanged; any other refusal names its one
/// startup cause.
fn startup_refusal(error: StartupError) -> DoctorRefusal {
    let runtime_configuration = matches!(error, StartupError::RuntimeConfig(_));
    let diagnostics = match error {
        StartupError::RuntimeConfig(cause) => crate::runtime_config_diagnostics(&cause),
        other => vec![startup_diagnostic(other)],
    };
    DoctorRefusal {
        diagnostics,
        runtime_configuration,
    }
}

fn startup_diagnostic(error: StartupError) -> Diagnostic {
    if let StartupError::FieldPatternSyntax {
        entity_id,
        field_id,
    } = error
    {
        return diagnostic(
            "breg.field.pattern-syntax-invalid",
            &format!("recordTypes[{entity_id}].fields[{field_id}].pattern"),
            "the persisted field pattern has invalid PostgreSQL ARE syntax; correct the expression and rerun schema-test before packaging; a failed activation requires restoration of the pre-activation backup before changing the pinned target",
        );
    }
    if let StartupError::ReviewAuthorityMissing {
        authority,
        retained_submissions,
    } = error
    {
        let noun = if retained_submissions == 1 {
            "submission"
        } else {
            "submissions"
        };
        return diagnostic(
            "startup.review-authority.missing",
            &format!("/reviewAuthorities/{authority}"),
            &format!(
                "runtime review authority `{authority}` is absent but required by \
                 {retained_submissions} retained review {noun}; restore the exact authority and \
                 producer binding, reconcile or complete those requests through the source \
                 request and review-authority workflows, then remove the binding and rerun \
                 doctor; \
                 accepted reviews do not time out"
            ),
        );
    }
    if let StartupError::InstanceIdChangedWithPendingDeliveries {
        stored_source,
        configured_instance_id,
        pending_deliveries,
    } = error
    {
        let noun = if pending_deliveries == 1 {
            "delivery was"
        } else {
            "deliveries were"
        };
        return diagnostic(
            "startup.instance-id.pending-deliveries",
            "identity.instanceId",
            &format!(
                "{pending_deliveries} pending hook {noun} captured under event source \
                 `{stored_source}`, but identity.instanceId `{configured_instance_id}` derives \
                 another source and the delivery worker would dead-letter them; restore the \
                 previous identity.instanceId until those deliveries drain, then change it and \
                 rerun doctor"
            ),
        );
    }
    if let StartupError::RetainedHookBindings {
        retained_deliveries,
    } = error
    {
        let noun = if retained_deliveries == 1 {
            "delivery needs"
        } else {
            "deliveries need"
        };
        return diagnostic(
            "startup.hook.retained-bindings",
            "hooks",
            &format!(
                "{retained_deliveries} retained local hook {noun} a program this package does not hold; run `bregctl hook list` to identify rows where bindingActive is false, then either start the package they were captured under until they drain or explicitly discard each delivery with its current generation; stop the runtime before discarding pending work, and retry an active lease only after it expires"
            ),
        );
    }
    if let StartupError::DatabaseIndexInvalid { index, repair } = error {
        return diagnostic(
            "startup.database.index-invalid",
            "database.indexes",
            &registry_breg::migration::index_repair_message(&index, &repair),
        );
    }
    if let StartupError::RowPoliciesOutdated { policies, remedy } = error {
        return diagnostic(
            "startup.database.row-policies-outdated",
            "database.rowPolicies",
            &registry_breg::migration::outdated_row_policies_message(&policies, remedy),
        );
    }
    if let StartupError::DatabaseCatalogDrift { objects } = error {
        if objects == [registry_breg::ACTION_CONTINUATIONS_TABLE] {
            return diagnostic(
                "startup.database.catalog-drift",
                "database.catalog",
                &format!(
                    "the table {} is missing from the managed database catalog; it holds no Record, only the earlier registers under which a prepared Action command may still be sent; keep the registry stopped, then either restore a backup taken under the active package, or build a package with your next change and activate it with `bregctl apply`, which makes the table again; after that apply, clients hold the commands they prepared under a register before the one you replace",
                    registry_breg::ACTION_CONTINUATIONS_TABLE
                ),
            );
        }
        return diagnostic(
            "startup.database.catalog-drift",
            "database.catalog",
            &format!(
                "the managed database catalog differs from the runtime package at: {}; keep the registry stopped, restore the database from a backup taken under the active package by following the backup-and-restore runbook, then rerun doctor; the named identifiers locate drift but do not establish that deleting or reconstructing an object preserves its data",
                objects.join(", ")
            ),
        );
    }
    // The package refusal carries its own closed-vocabulary cause. Name it
    // inside the one package check instead of collapsing every package fault
    // into the same sentence; both vocabularies are value free.
    if let StartupError::PackageRefused(cause) = error {
        if matches!(cause, PackageError::DeploymentIdentity) {
            return diagnostic(
                "breg.posture.placeholder-identity",
                "package",
                "Replace canonicalBaseIri and rebuild the package, start with rstack dev, or declare development with REGISTRY_STACK_POSTURE=development or --posture development.",
            );
        }
        return diagnostic(
            "startup.package.refused",
            "package",
            &format!("the runtime package was refused: {cause}"),
        );
    }
    if let StartupError::PackageEnvelopeRefused(cause) = error {
        return diagnostic("startup.package.refused", "package", &cause);
    }
    // The shared key set rule names the rule and the key's position, never a
    // key value.
    if let StartupError::StaticKeySet(cause) = error {
        return diagnostic(
            "startup.oidc.refused",
            "authentication.oidc",
            &format!("the OIDC key set was refused: {cause}"),
        );
    }
    // The writer's own refusal names the rule and the recovery step, and
    // never a path or a secret.
    if let StartupError::AuditDestination(reason) = error {
        return diagnostic(
            "startup.audit.refused",
            "audit",
            &format!("the audit destination was refused: {reason}"),
        );
    }
    if let StartupError::EventDestinations(reason) = error {
        let path = reason
            .split_whitespace()
            .next()
            .filter(|path| path.starts_with("reviewAuthorities."))
            .unwrap_or("destinations.hooks");
        return diagnostic("startup.hook-destinations.refused", path, &reason);
    }
    let (code, path, message) = match error {
        StartupError::RuntimeConfig(_) => {
            unreachable!("startup_refusal reports every runtime configuration diagnostic")
        }
        StartupError::PackageRefused(_)
        | StartupError::PackageEnvelopeRefused(_)
        | StartupError::StaticKeySet(_)
        | StartupError::AuditDestination(_) => {
            unreachable!("handled above")
        }
        StartupError::ReviewAuthorityMissing { .. }
        | StartupError::InstanceIdChangedWithPendingDeliveries { .. } => {
            unreachable!("handled above")
        }
        StartupError::DatabaseConnection(cause) => database_connection_diagnostic(cause),
        StartupError::FieldPatternSyntax { .. } => unreachable!("handled before match"),
        StartupError::PostureMismatch { .. } => unreachable!("handled in run"),
        StartupError::DatabaseUnready => (
            "startup.database.unready",
            "database",
            "the database is not ready for the runtime package",
        ),
        StartupError::DatabaseInMaintenance => (
            "startup.database.unready",
            "database",
            "the database is in maintenance after an apply that did not finish. Run the same `bregctl apply` again, or assess it with `bregctl migration reconcile`. `bregctl status` names the package",
        ),
        StartupError::DefinitionsChanged => (
            "startup.database.definitions-changed",
            "database.catalog",
            "a definition or a column in the database differs from the runtime package, and no other managed object is missing or added. A restore from pg_dump can cause this, and so can a person. Keep the registry stopped and run `bregctl instance-claim adopt`: it writes the row policies, the views, the field rules and the conditional unique indexes of the package again, names each one that it changed, and refuses when anything else differs. Compare these with the original or an older backup. If it refuses, find out who changed the database, or restore a backup taken under the active package",
        ),
        StartupError::PolicyRole(fault) => ("startup.database.unready", "database", fault.reason()),
        StartupError::PrerequisiteMissing(reason) => {
            ("startup.database.unready", "database", reason)
        }
        StartupError::SchemaTestSetupRefused(_) => {
            unreachable!("only schema-test preparation raises it")
        }
        StartupError::TimerTestControl => (
            "startup.timer-test-control.refused",
            "timerTestControl",
            "the record-timer native test control was refused",
        ),
        StartupError::DatabaseCatalogDrift { .. }
        | StartupError::RowPoliciesOutdated { .. }
        | StartupError::DatabaseIndexInvalid { .. } => {
            unreachable!("handled above")
        }
        StartupError::DatabaseUninitialized => (
            "startup.database.uninitialized",
            "database",
            "the database records no activated package: run bregctl apply --package DIR --initial to activate the first package",
        ),
        StartupError::UnrecognizedDatabase => (
            "startup.database.unrecognized",
            "database",
            "the database holds registry state this release does not recognise: a release reads only the state its predecessor wrote, so upgrade the database one release at a time",
        ),
        StartupError::Pre1_0Schema => (
            "startup.database.pre-1-0-schema",
            "database",
            crate::PRE_1_0_SCHEMA_RECOVERY,
        ),
        StartupError::DatabaseIdentityMismatch => (
            "startup.database.identity-mismatch",
            "database",
            "the database records a different database id than identity.databaseId: point database.runtimeUrlRef at the database it names or correct identity.databaseId",
        ),
        StartupError::ActivePackageMismatch => (
            "startup.package.not-active",
            "package",
            "the database has not activated the package at package.root: run bregctl plan --package DIR then bregctl apply --package DIR",
        ),
        StartupError::InstanceClaimMismatch => (
            "startup.instance-claim.mismatch",
            "database",
            "the database is not the instance the Registry's claim names, as a restored copy is: once the original is retired, run bregctl instance-claim adopt with the release that built the active package",
        ),
        StartupError::RuntimeWriteAuthority => (
            "startup.runtime-role.can-write",
            "database",
            "the runtime role can write the activation ledger or the registry state: run bregctl apply --package DIR to name the object and the fix",
        ),
        StartupError::RuntimeGrantsMissing => (
            "startup.runtime-role.grants-missing",
            "database",
            "the runtime role is missing grants the active package gives it: run bregctl apply --package DIR to reissue them",
        ),
        StartupError::RoleModeChanged => (
            "startup.role-mode.changed",
            "database",
            "the database was activated for a separate runtime role but the runtime file names one role: run bregctl apply --package DIR to activate it for one role",
        ),
        StartupError::ExternalSources => (
            "startup.external-sources.refused",
            "externalSources",
            "check each binding for a unique ID, an absolute pack file, allowed fields, endpoint policies and an RFC 3339 grant cutoff, and that the database is reachable; a binding that fails its own checks only leaves its views unavailable",
        ),
        StartupError::ExternalProjectionRoleMode => (
            "startup.external-projections.role-mode",
            "database.roles",
            "indexed external projections require separate migration and runtime PostgreSQL roles",
        ),
        StartupError::Audit => (
            "startup.audit.refused",
            "audit",
            "the audit profile was refused: the hash key must resolve",
        ),
        StartupError::Cursor => (
            "startup.cursor.refused",
            "cursor",
            "the cursor profile was refused",
        ),
        // The dependency reports one refusal for its whole key source, so the
        // sentence names the closed set of causes without naming any value.
        StartupError::Oidc => (
            "startup.oidc.refused",
            "authentication.oidc",
            "the OIDC key source was refused: from this host the configured issuer must be reachable, must present a TLS certificate this host trusts, and must publish a key set holding at least one key for the configured algorithms",
        ),
        StartupError::Authentication => (
            "startup.authentication.refused",
            "authentication",
            "the authentication profile was refused: check the claim mapping, the accepted algorithms, and the audience against the package this runtime serves",
        ),
        StartupError::AuthenticationClientsUnlisted => (
            "startup.authentication.clients-unlisted",
            "authentication",
            registry_breg::auth::NAMED_CLIENT_NOT_LISTED_MESSAGE,
        ),
        StartupError::EventDestinations(_) => unreachable!("handled above"),
        StartupError::RetainedHookBindings { .. } => {
            unreachable!("retained hook binding diagnostics return before the generic mapping")
        }
        StartupError::ReviewBindings => (
            "startup.review-bindings.refused",
            "reviewBindings",
            "the retained review authority or executor bindings were refused",
        ),
        StartupError::ReviewInitiatorUpgrade => (
            "startup.review.initiator-upgrade",
            "reviewBindings",
            "retained Review requests use the previous release's initiator format. Use the previous matching Registry Stack release to finish or cancel the affected work before retrying",
        ),
        StartupError::AttachmentStorage => (
            "startup.attachment-storage.refused",
            "attachmentStorage",
            "the attachment binding was refused: check attachmentStorage and attachmentVerification credentials and urls, disabled S3 versioning, and the registry's pinned backend and verification policy",
        ),
        StartupError::FieldEncryption => (
            "startup.field-encryption.refused",
            "fieldEncryption",
            "the field-encryption key state was refused: an active package with encrypted fields requires a configured fieldEncryption provider that answers, and a stored key row the provider can unwrap",
        ),
        StartupError::Listener => (
            "startup.listener.refused",
            "listener",
            "the listener configuration was refused",
        ),
        StartupError::Shutdown => (
            "startup.shutdown.refused",
            "shutdown",
            "the shutdown configuration was refused",
        ),
        StartupError::BackgroundTaskStopped => (
            "startup.background-task.stopped",
            "backgroundTask",
            "a background task stopped before shutdown was requested",
        ),
        StartupError::Logging => (
            "startup.logging.refused",
            "logging",
            "the operational logging configuration was refused",
        ),
    };
    diagnostic(code, path, message)
}

fn database_connection_diagnostic(
    cause: DatabaseConnectionCause,
) -> (&'static str, &'static str, &'static str) {
    (cause.code(), cause.diagnostic_path(), cause.message())
}

fn diagnostic(code: &str, path: &str, message: &str) -> Diagnostic {
    Diagnostic {
        severity: DiagnosticSeverity::Error,
        code: code.to_owned(),
        path: path.to_owned(),
        message: message.to_owned(),
        related: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_breg::migration::RowPolicyRemedy;
    use registry_breg::package::PackageError;
    use registry_breg::runtime_config::RuntimeConfigError;
    use registry_platform_config::MetricsBindError;
    use std::collections::HashSet;

    #[test]
    fn package_identity_refusal_names_both_posture_remedies() {
        let refusal = startup_diagnostic(StartupError::PackageRefused(
            PackageError::DeploymentIdentity,
        ));
        assert_eq!(refusal.code, "breg.posture.placeholder-identity");
        assert!(refusal.message.contains("canonicalBaseIri"));
        assert!(refusal.message.contains("rstack dev"));
        assert!(refusal.message.contains("--posture development"));
        assert!(refusal
            .message
            .contains("REGISTRY_STACK_POSTURE=development"));
    }

    #[test]
    fn checked_dependencies_is_pinned_to_startups_own_vocabulary() {
        // `CHECKED_DEPENDENCIES` is a hand-typed success-report vocabulary.
        // Tie it to `startup_diagnostic`'s own failure-path vocabulary so the
        // two cannot silently drift apart: collect the path every distinctly
        // checked `StartupError` variant reports, and assert the resulting
        // set is exactly `CHECKED_DEPENDENCIES`'s set. The `RuntimeConfig`
        // case contributes the literal "runtimeConfig": it covers all 27
        // `RuntimeConfigError` causes as one stage, already exercised by
        // `runtime_config_causes_are_named_the_way_verify_already_names_them`.
        //
        // Three `StartupError` variants are left out of the iterated set
        // because `prepare()` never constructs them as a distinct check:
        // - `Shutdown` is only constructed inside `serve_until_shutdown`,
        //   `shutdown_signal`, and `first_shutdown_signal` (startup.rs); none
        //   of those run inside `prepare()`, and doctor never calls `serve()`.
        // - `Logging` is only constructed inside `operational_log_level`
        //   (startup.rs), which only `main.rs` calls, before `prepare()` or
        //   `serve()` run.
        // - `Listener` is reachable from `prepare()`, but only through
        //   `map_runtime_config_error`'s
        //   `RuntimeConfigError::InvalidMetricsListener => StartupError::Listener`
        //   arm, fired during the same `load_runtime_config()` parse that
        //   produces every other `RuntimeConfigError`. It names no check
        //   `prepare()` performs separately from `runtimeConfig`, so counting
        //   it here would double-count that one stage under a second name.
        let distinctly_checked = [
            StartupError::PackageRefused(PackageError::Integrity),
            StartupError::DatabaseConnection(DatabaseConnectionCause::Unreachable),
            StartupError::DatabaseUnready,
            StartupError::DatabaseInMaintenance,
            StartupError::DefinitionsChanged,
            StartupError::DatabaseCatalogDrift {
                objects: vec!["registry_data.example_idx".to_owned()],
            },
            StartupError::RowPoliciesOutdated {
                policies: vec!["registry_data.example.example_policy".to_owned()],
                remedy: RowPolicyRemedy::ActivateSuccessor,
            },
            StartupError::DatabaseIndexInvalid {
                index: "registry_data.example_idx".to_owned(),
                repair: "DROP INDEX CONCURRENTLY \"registry_data\".\"example_idx\"".to_owned(),
            },
            StartupError::DatabaseUninitialized,
            StartupError::UnrecognizedDatabase,
            StartupError::Pre1_0Schema,
            StartupError::InstanceClaimMismatch,
            StartupError::RuntimeWriteAuthority,
            StartupError::RuntimeGrantsMissing,
            StartupError::RoleModeChanged,
            StartupError::DatabaseIdentityMismatch,
            StartupError::ActivePackageMismatch,
            StartupError::Audit,
            StartupError::Cursor,
            StartupError::Oidc,
            StartupError::Authentication,
            StartupError::EventDestinations(
                "the event destination bindings were refused".to_owned(),
            ),
            StartupError::FieldEncryption,
            StartupError::ReviewBindings,
        ];

        let reported_paths: HashSet<String> = distinctly_checked
            .into_iter()
            .map(|error| {
                let path = startup_diagnostic(error).path;
                if path.starts_with("database.") {
                    "database".to_owned()
                } else {
                    path
                }
            })
            .chain(std::iter::once("runtimeConfig".to_owned()))
            .collect();
        let checked_dependencies: HashSet<String> = CHECKED_DEPENDENCIES
            .into_iter()
            .map(str::to_owned)
            .collect();

        assert_eq!(
            reported_paths, checked_dependencies,
            "CHECKED_DEPENDENCIES must name exactly the checks prepare() can \
             distinctly fail; update it (or the exclusions documented above) \
             when they diverge"
        );
    }

    #[test]
    fn checked_dependencies_has_no_duplicate_entries() {
        let mut seen = HashSet::new();
        for dependency in CHECKED_DEPENDENCIES {
            assert!(
                seen.insert(dependency),
                "duplicate entry in CHECKED_DEPENDENCIES: {dependency}"
            );
        }
    }

    #[test]
    fn a_copy_is_adopted_with_the_release_that_built_the_active_package() {
        let diagnostic = startup_diagnostic(StartupError::InstanceClaimMismatch);
        assert!(
            diagnostic.message.contains(
                "run bregctl instance-claim adopt with the release that built the active package"
            ),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn native_pattern_failure_preserves_the_authored_address_and_recovery_guidance() {
        let diagnostic = startup_diagnostic(StartupError::FieldPatternSyntax {
            entity_id: "entry".to_owned(),
            field_id: "identifier".to_owned(),
        });
        assert_eq!(diagnostic.code, "breg.field.pattern-syntax-invalid");
        assert_eq!(
            diagnostic.path,
            "recordTypes[entry].fields[identifier].pattern"
        );
        for repair in [
            "correct the expression",
            "schema-test",
            "backup",
            "pinned target",
        ] {
            assert!(diagnostic.message.contains(repair));
        }
        assert!(!diagnostic.message.contains("registry_data"));
        assert!(!diagnostic.message.contains("breg_pattern_"));
    }

    #[test]
    fn missing_review_authority_names_the_binding_count_and_supported_recovery() {
        let diagnostic = startup_diagnostic(StartupError::ReviewAuthorityMissing {
            authority: "casework-retained".to_owned(),
            retained_submissions: 2,
        });
        assert_eq!(diagnostic.code, "startup.review-authority.missing");
        assert_eq!(diagnostic.path, "/reviewAuthorities/casework-retained");
        for detail in [
            "casework-retained",
            "2 retained review submissions",
            "exact authority and producer binding",
            "source request and review-authority workflows",
            "rerun doctor",
            "do not time out",
        ] {
            assert!(
                diagnostic.message.contains(detail),
                "missing diagnostic detail {detail}: {}",
                diagnostic.message
            );
        }
    }

    #[test]
    fn retained_local_hooks_name_the_bounded_recovery_path() {
        let diagnostic = startup_diagnostic(StartupError::RetainedHookBindings {
            retained_deliveries: 2,
        });
        assert_eq!(diagnostic.code, "startup.hook.retained-bindings");
        assert_eq!(diagnostic.path, "hooks");
        for detail in [
            "2 retained local hook deliveries need",
            "bregctl hook list",
            "bindingActive is false",
            "start the package they were captured under",
            "explicitly discard",
            "stop the runtime",
            "active lease",
        ] {
            assert!(
                diagnostic.message.contains(detail),
                "missing diagnostic detail {detail}: {}",
                diagnostic.message
            );
        }
    }

    #[test]
    fn instance_id_change_with_pending_deliveries_names_both_identifiers_and_the_recovery() {
        let diagnostic = startup_diagnostic(StartupError::InstanceIdChangedWithPendingDeliveries {
            stored_source: "urn:registrystack:registry:licences:instance:previous".to_owned(),
            configured_instance_id: "renamed".to_owned(),
            pending_deliveries: 1,
        });
        assert_eq!(diagnostic.code, "startup.instance-id.pending-deliveries");
        assert_eq!(diagnostic.path, "identity.instanceId");
        for detail in [
            "1 pending hook delivery was",
            "`urn:registrystack:registry:licences:instance:previous`",
            "identity.instanceId `renamed`",
            "dead-letter",
            "restore the previous identity.instanceId until those deliveries drain",
        ] {
            assert!(
                diagnostic.message.contains(detail),
                "missing diagnostic detail {detail}: {}",
                diagnostic.message
            );
        }
    }

    #[test]
    fn startup_value_disclosure_threat_is_enforced_by_a_closed_negative_class_mapping() {
        let cases = [
            (
                StartupError::PackageRefused(PackageError::Integrity),
                "startup.package.refused",
                "package",
            ),
            (
                StartupError::DatabaseConnection(DatabaseConnectionCause::Unreachable),
                "startup.database.unreachable",
                "database.runtimeUrlRef",
            ),
            (
                StartupError::DatabaseConnection(DatabaseConnectionCause::Capacity),
                "startup.database.capacity-exhausted",
                "database",
            ),
            (
                StartupError::DatabaseConnection(DatabaseConnectionCause::Tls),
                "startup.database.tls-refused",
                "database",
            ),
            (
                StartupError::DatabaseConnection(DatabaseConnectionCause::Authentication),
                "startup.database.authentication-refused",
                "database.runtimeUrlRef",
            ),
            (
                StartupError::DatabaseConnection(DatabaseConnectionCause::DatabaseMissing),
                "startup.database.missing",
                "database.runtimeUrlRef",
            ),
            (
                StartupError::DatabaseConnection(DatabaseConnectionCause::Timeout),
                "startup.database.timeout",
                "database",
            ),
            (
                StartupError::DatabaseConnection(DatabaseConnectionCause::Configuration),
                "startup.database.configuration-refused",
                "database",
            ),
            (
                StartupError::DatabaseConnection(DatabaseConnectionCause::Secret),
                "startup.database.secret-refused",
                "database",
            ),
            (
                StartupError::DatabaseUnready,
                "startup.database.unready",
                "database",
            ),
            (
                StartupError::DatabaseInMaintenance,
                "startup.database.unready",
                "database",
            ),
            (
                StartupError::DefinitionsChanged,
                "startup.database.definitions-changed",
                "database.catalog",
            ),
            (
                StartupError::TimerTestControl,
                "startup.timer-test-control.refused",
                "timerTestControl",
            ),
            (
                StartupError::DatabaseCatalogDrift {
                    objects: vec!["registry_data.example_idx".to_owned()],
                },
                "startup.database.catalog-drift",
                "database.catalog",
            ),
            (
                StartupError::RowPoliciesOutdated {
                    policies: vec!["registry_data.example.example_policy".to_owned()],
                    remedy: RowPolicyRemedy::ActivateSuccessor,
                },
                "startup.database.row-policies-outdated",
                "database.rowPolicies",
            ),
            (
                StartupError::RowPoliciesOutdated {
                    policies: vec!["registry_data.example.example_policy".to_owned()],
                    remedy: RowPolicyRemedy::FindTheChange,
                },
                "startup.database.row-policies-outdated",
                "database.rowPolicies",
            ),
            (
                StartupError::DatabaseIndexInvalid {
                    index: "registry_data.example_idx".to_owned(),
                    repair: "DROP INDEX CONCURRENTLY \"registry_data\".\"example_idx\"".to_owned(),
                },
                "startup.database.index-invalid",
                "database.indexes",
            ),
            (
                StartupError::DatabaseUninitialized,
                "startup.database.uninitialized",
                "database",
            ),
            (
                StartupError::UnrecognizedDatabase,
                "startup.database.unrecognized",
                "database",
            ),
            (
                StartupError::Pre1_0Schema,
                "startup.database.pre-1-0-schema",
                "database",
            ),
            (
                StartupError::InstanceClaimMismatch,
                "startup.instance-claim.mismatch",
                "database",
            ),
            (
                StartupError::RuntimeWriteAuthority,
                "startup.runtime-role.can-write",
                "database",
            ),
            (
                StartupError::RuntimeGrantsMissing,
                "startup.runtime-role.grants-missing",
                "database",
            ),
            (
                StartupError::RoleModeChanged,
                "startup.role-mode.changed",
                "database",
            ),
            (StartupError::Audit, "startup.audit.refused", "audit"),
            (
                StartupError::AuditDestination("the audit file could not be opened".to_owned()),
                "startup.audit.refused",
                "audit",
            ),
            (StartupError::Cursor, "startup.cursor.refused", "cursor"),
            (
                StartupError::Oidc,
                "startup.oidc.refused",
                "authentication.oidc",
            ),
            (
                StartupError::Authentication,
                "startup.authentication.refused",
                "authentication",
            ),
            (
                StartupError::EventDestinations(
                    "the event destination bindings were refused".to_owned(),
                ),
                "startup.hook-destinations.refused",
                "destinations.hooks",
            ),
            (
                StartupError::EventDestinations(
                    registry_breg::event_destination::EventDestinationActivationError::RepeatedSigningKey {
                        first: "reviewAuthorities.alpha.completion.hmacSha256KeyRef".to_owned(),
                        second: "reviewAuthorities.beta.completion.hmacSha256KeyRef".to_owned(),
                    }
                    .to_string(),
                ),
                "startup.hook-destinations.refused",
                "reviewAuthorities.alpha.completion.hmacSha256KeyRef",
            ),
            (
                StartupError::FieldEncryption,
                "startup.field-encryption.refused",
                "fieldEncryption",
            ),
            (
                StartupError::ReviewBindings,
                "startup.review-bindings.refused",
                "reviewBindings",
            ),
            (
                StartupError::Listener,
                "startup.listener.refused",
                "listener",
            ),
            (
                StartupError::Shutdown,
                "startup.shutdown.refused",
                "shutdown",
            ),
            (
                StartupError::BackgroundTaskStopped,
                "startup.background-task.stopped",
                "backgroundTask",
            ),
            (StartupError::Logging, "startup.logging.refused", "logging"),
        ];

        for (error, expected_code, expected_path) in cases {
            // TimerTestControl is already one closed, value-free error with no
            // wrapped dependency cause. Its diagnostic may reuse that exact
            // safe text; every other class must replace its rendered cause.
            let has_no_dependency_cause = matches!(error, StartupError::TimerTestControl);
            let rendered_dependency_error = error.to_string();
            let diagnostic = startup_diagnostic(error);
            assert_eq!(diagnostic.code, expected_code);
            assert_eq!(diagnostic.path, expected_path);
            if has_no_dependency_cause {
                assert_eq!(
                    diagnostic.message,
                    "the record-timer native test control was refused"
                );
            } else {
                assert!(!diagnostic.message.contains(&rendered_dependency_error));
            }
        }

        let capacity = startup_diagnostic(StartupError::DatabaseConnection(
            DatabaseConnectionCause::Capacity,
        ));
        assert_eq!(
            capacity.message,
            "the database connection capacity is exhausted; free connections or increase PostgreSQL connection capacity"
        );
    }

    #[test]
    fn package_causes_are_named_inside_the_one_package_refusal() {
        // A stale runtime that refuses the package this project builds must be
        // diagnosable: the supervisor's report names which package check
        // failed. The code and path stay the ones `CHECKED_DEPENDENCIES`
        // names, so the single package stage keeps reporting under one name.
        let causes = [
            PackageError::UnsafePath,
            PackageError::Bounds,
            PackageError::Read,
            PackageError::CanonicalJson,
            PackageError::Closure,
            PackageError::Integrity,
            PackageError::Binding,
            PackageError::Derivation,
            PackageError::MigrationPlan,
            PackageError::Permissions,
            PackageError::Envelope,
        ];
        let mut messages = HashSet::new();
        for cause in &causes {
            let diagnostic = startup_diagnostic(StartupError::PackageRefused(cause.clone()));
            assert_eq!(diagnostic.code, "startup.package.refused");
            assert_eq!(diagnostic.path, "package");
            assert!(
                diagnostic.message.ends_with(&cause.to_string()),
                "{} does not name {cause}",
                diagnostic.message
            );
            assert!(
                messages.insert(diagnostic.message),
                "two package causes report the same message"
            );
        }
        assert_eq!(messages.len(), causes.len());
    }

    #[test]
    fn a_database_that_runs_another_package_or_database_id_names_the_next_command() {
        let database = startup_diagnostic(StartupError::DatabaseIdentityMismatch);
        assert_eq!(database.code, "startup.database.identity-mismatch");
        assert_eq!(database.path, "database");
        assert!(database.message.contains("identity.databaseId"));

        let package = startup_diagnostic(StartupError::ActivePackageMismatch);
        assert_eq!(package.code, "startup.package.not-active");
        assert_eq!(package.path, "package");
        assert!(package.message.contains("bregctl plan --package DIR"));
        assert!(package.message.contains("bregctl apply --package DIR"));
    }

    #[test]
    fn catalog_drift_recovery_is_safe_for_data_bearing_objects() {
        for object in ["registry_data.entry", "registry_data.entry.required_label"] {
            let diagnostic = startup_diagnostic(StartupError::DatabaseCatalogDrift {
                objects: vec![object.to_owned()],
            });
            assert_eq!(diagnostic.code, "startup.database.catalog-drift");
            assert!(diagnostic.message.contains(object));
            assert!(diagnostic.message.contains("backup"));
            assert!(diagnostic.message.contains("registry stopped"));
            assert!(diagnostic.message.contains("preserves its data"));
            for unsafe_instruction in ["database/ddl.sql", "drop one", "recreate one"] {
                assert!(
                    !diagnostic.message.contains(unsafe_instruction),
                    "catalog recovery must not recommend `{unsafe_instruction}` for {object}: {}",
                    diagnostic.message
                );
            }
        }
    }

    #[test]
    fn an_unusable_index_is_repaired_in_place_and_never_from_a_backup() {
        let repair = "DROP INDEX CONCURRENTLY \"registry_data\".\"example_idx_ccnew\"";
        let diagnostic = startup_diagnostic(StartupError::DatabaseIndexInvalid {
            index: "registry_data.example_idx_ccnew".to_owned(),
            repair: repair.to_owned(),
        });
        assert_eq!(diagnostic.code, "startup.database.index-invalid");
        assert!(diagnostic.message.contains(repair));
        assert!(diagnostic.message.contains("migration role"));
        assert!(!diagnostic.message.contains("backup"));
    }

    #[test]
    fn catalog_drift_keeps_structural_identifiers_actionable() {
        let diagnostic = startup_diagnostic(StartupError::DatabaseCatalogDrift {
            objects: vec!["registry_data.example_idx".to_owned()],
        });
        assert_eq!(diagnostic.code, "startup.database.catalog-drift");
        assert!(diagnostic.message.contains("registry_data.example_idx"));
        assert!(diagnostic.message.contains("backup"));
        assert!(!diagnostic.message.contains("reapply"));
        assert!(!diagnostic.message.contains("apply the active package"));
        assert!(!diagnostic.message.contains("migration plan"));
    }

    #[test]
    fn runtime_config_causes_are_named_by_their_breg_runtime_codes() {
        // Every closed-vocabulary configuration cause `RuntimeConfigError`
        // carries is named by its own `breg.runtime.*` code and pointer,
        // matching `bregctl verify`, instead of collapsing into one generic
        // runtime-configuration refusal.
        let cases = [
            (
                RuntimeConfigError::InvalidBinding,
                "breg.runtime.invalid-binding",
                "",
            ),
            (
                RuntimeConfigError::InvalidListener,
                "breg.runtime.invalid-listener",
                "/listener",
            ),
            (
                RuntimeConfigError::PublicBind,
                "breg.runtime.public-bind",
                "/listener/bind",
            ),
            (
                RuntimeConfigError::InvalidMetricsListener(MetricsBindError::PortZero),
                "breg.runtime.invalid-metrics-listener",
                "/metricsListener",
            ),
            (
                RuntimeConfigError::InvalidSecretProvider,
                "breg.runtime.invalid-secret-provider",
                "/secretProviders",
            ),
            (
                RuntimeConfigError::SecretProviderRootUnavailable,
                "breg.runtime.secret-provider-root-unavailable",
                "/secretProviders/file/root",
            ),
            (
                RuntimeConfigError::UnsafeSecretProviderRoot,
                "breg.runtime.unsafe-secret-provider-root",
                "/secretProviders/file/root",
            ),
            (
                RuntimeConfigError::InvalidDatabase,
                "breg.runtime.invalid-database",
                "/database",
            ),
            (
                RuntimeConfigError::InvalidPackage,
                "breg.runtime.invalid-package",
                "/package",
            ),
            (
                RuntimeConfigError::PackageRootUnavailable,
                "breg.runtime.package-root-unavailable",
                "/package/root",
            ),
            (
                RuntimeConfigError::UnsafePackageRoot,
                "breg.runtime.unsafe-package-root",
                "/package/root",
            ),
            (
                RuntimeConfigError::InvalidOidc,
                "breg.runtime.invalid-oidc",
                "/authentication/oidc/issuers",
            ),
            (
                RuntimeConfigError::InvalidOidcLeeway {
                    pointer: "/authentication/oidc/issuers/primary/leewayMilliseconds".to_owned(),
                },
                "breg.runtime.invalid-oidc-leeway",
                "/authentication/oidc/issuers/primary/leewayMilliseconds",
            ),
            (
                RuntimeConfigError::InvalidAudit,
                "breg.runtime.invalid-audit",
                "/audit",
            ),
            (
                RuntimeConfigError::MissingAuditRetention,
                "breg.runtime.invalid-audit",
                "/audit",
            ),
            (
                RuntimeConfigError::InvalidCursor,
                "breg.runtime.invalid-cursor",
                "/cursor",
            ),
            (
                RuntimeConfigError::InvalidEventDestination,
                "breg.runtime.invalid-hook-destination",
                "/destinations/hooks",
            ),
            (
                RuntimeConfigError::InvalidFieldEncryption,
                "breg.runtime.invalid-field-encryption",
                "/fieldEncryption",
            ),
            (
                RuntimeConfigError::InvalidBounds,
                "breg.runtime.invalid-bounds",
                "/operationalTimeouts",
            ),
            (RuntimeConfigError::Secret, "breg.runtime.secret", ""),
            (
                RuntimeConfigError::SecretFile(
                    registry_platform_config::SecretFileCheck::HardLinked,
                ),
                "breg.runtime.secret",
                "",
            ),
        ];

        for (cause, expected_code, expected_path) in cases {
            let message = cause.to_string();
            let refusal = startup_refusal(StartupError::RuntimeConfig(cause));
            assert!(refusal.runtime_configuration);
            let [diagnostic] = refusal.diagnostics.as_slice() else {
                panic!("one runtime rule reports one diagnostic");
            };
            assert_eq!(diagnostic.code, expected_code);
            assert_eq!(diagnostic.path, expected_path);
            assert!(diagnostic
                .message
                .starts_with(&format!("{message}; next: ")));
        }
    }

    #[test]
    fn a_refused_runtime_file_reports_every_reader_diagnostic_unchanged() {
        use registry_breg::runtime_config::{
            parse_runtime_config_with_env, RUNTIME_CONFIG_API_VERSION, RUNTIME_CONFIG_KIND,
        };
        let refused = parse_runtime_config_with_env(
            &format!(
                "apiVersion: {RUNTIME_CONFIG_API_VERSION}\nkind: {RUNTIME_CONFIG_KIND}\nlistenr: {{}}\naudt: {{}}\n"
            ),
            |_| None, registry_platform_config::DeclaredPosture { posture: registry_platform_config::Posture::Production, source: registry_platform_config::PostureSource::Default }
        )
        .expect_err("unknown keys are refused");
        let refusal = startup_refusal(StartupError::RuntimeConfig(refused));
        assert!(refusal.runtime_configuration);
        let unknown = refusal
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config.unknown-key")
            .map(|diagnostic| diagnostic.path.as_str())
            .collect::<Vec<_>>();
        assert_eq!(unknown, ["/listenr", "/audt"]);
        assert!(refusal
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.message.contains("; next: ")));
    }

    #[test]
    fn a_refused_static_key_set_keeps_the_key_source_code_and_names_the_rule() {
        let diagnostic = startup_diagnostic(StartupError::StaticKeySet(
            registry_breg::startup::StaticJwksError::PrivateKeyMember {
                key: 0,
                member: "d",
            },
        ));
        assert_eq!(diagnostic.code, "startup.oidc.refused");
        assert_eq!(diagnostic.path, "authentication.oidc");
        assert!(
            diagnostic
                .message
                .contains("key 0 carries the private-key member \"d\""),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn authentication_dependency_refusals_name_the_causes_an_operator_checks() {
        let key_source = startup_diagnostic(StartupError::Oidc);
        assert_eq!(key_source.code, "startup.oidc.refused");
        assert_eq!(key_source.path, "authentication.oidc");
        for cause in ["reachable", "TLS", "key set", "issuer"] {
            assert!(
                key_source.message.contains(cause),
                "{cause}: {}",
                key_source.message
            );
        }

        let profile = startup_diagnostic(StartupError::Authentication);
        assert_eq!(profile.code, "startup.authentication.refused");
        assert_eq!(profile.path, "authentication");
        for cause in ["claim", "algorithm", "audience"] {
            assert!(
                profile.message.contains(cause),
                "{cause}: {}",
                profile.message
            );
        }

        let unlisted = startup_diagnostic(StartupError::AuthenticationClientsUnlisted);
        assert_eq!(unlisted.code, "startup.authentication.clients-unlisted");
        assert_eq!(unlisted.path, "authentication");
        assert!(
            unlisted.message.contains("authentication.oidc.issuers"),
            "{}",
            unlisted.message
        );
        assert!(
            !unlisted
                .message
                .contains("authentication.oidc.allowedClients"),
            "{}",
            unlisted.message
        );
        for fix in [
            "requesterClients",
            "entry that reaches its profile",
            "trusted actor",
            "consent recipient",
            "allowedClients",
            "unrestricted",
        ] {
            assert!(
                unlisted.message.contains(fix),
                "{fix}: {}",
                unlisted.message
            );
        }

        for diagnostic in [key_source, profile, unlisted] {
            assert!(!diagnostic.message.contains("http"));
            assert!(!diagnostic.message.contains("://"));
        }
    }
}
