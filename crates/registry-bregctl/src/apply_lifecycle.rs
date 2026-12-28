// SPDX-License-Identifier: Apache-2.0
//! Authority-preserving Registry package activation.

use std::io::Read;
use std::path::{Path, PathBuf};

use registry_breg::audit::RegistryAudit;
use registry_breg::migration::{
    apply_verified_package_with_report, bind_active_package, operator_reference_is_well_formed,
    plan_verified_package, read_activation_status, read_recorded_registry_state,
    successor_plan_is_empty_with_predecessor, ActivationDeployment, ActivationPlan,
    ActivationStatus, AppliedActivation, AppliedFieldEncryptionKeySource, ApplyOutcome,
    ApplyPrecondition, ApplyRoles, ApplyTimeouts, ApplyVerifiedPackageRequest,
    DestructiveBackupEvidence, MigrationError, RecordedRegistryState, UnchangedActivation,
};
use registry_breg::open_work_report::{BlockedOpenWork, OpenImportRunImpact, OpenProposalImpact};
use registry_breg::package::{
    MigrationInspectionSummary, PackageError, VerifiedPredecessorPackage,
};
use registry_breg::postgres::{ConnectionConfig, ExpectedRegistryIdentity};
use registry_breg::runtime_config::{
    load_runtime_config_without_package_root, RuntimeConfig, RuntimeConfigError,
};
use registry_breg::unattended::{unattended_reasons, SuccessorChecks, UnattendedReason};
use sha2::{Digest, Sha256};

#[derive(Debug)]
pub(crate) enum ApplyLifecycleError {
    RuntimeConfigPath,
    RuntimeConfig(RuntimeConfigError),
    TargetPackagePath,
    CurrentPackage(PackageError),
    TargetPackage(PackageError),
    /// The target package is not the one `--expected-digest` names. Both
    /// values are package digests, which are identities and not secrets.
    PackageDigestMismatch {
        expected: String,
        found: String,
    },
    /// The runtime identity is not the one `--expected-database-id` names.
    /// Both values are deployment identities and not secrets.
    DatabaseIdMismatch {
        expected: String,
        found: String,
    },
    Uninitialized,
    /// `--initial` names the package that is already active, and applying it
    /// again would record an activation.
    AlreadyInitialized,
    /// The apply failed, and the database now records the target as its
    /// active, ready package.
    AlreadyAtTarget,
    EventDestinations(String),
    FieldEncryptionConfiguration,
    DatabaseConfiguration,
    TimeoutConfiguration,
    BackupArgument,
    Runtime,
    Audit,
    /// The file of this program could not be read, so an apply with no person
    /// present could not record which program decided it.
    ProgramFile(std::io::ErrorKind),
    /// The package needs a person and the apply runs unattended. Never
    /// empty: every reason `plan` reports for the same package.
    NeedsAPerson(Vec<UnattendedReason>),
    Apply(MigrationError),
}

/// Whether the lifecycle activates the package or only runs the checks an
/// activation runs, writing nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LifecycleMode {
    Apply,
    Plan,
}

pub(crate) struct ApplyLifecycleRequest<'a> {
    pub runtime_config: &'a Path,
    pub package: &'a Path,
    pub initial: bool,
    pub backups: &'a [String],
    pub operator_reference: Option<&'a str>,
    pub expected_digest: Option<&'a str>,
    pub expected_database_id: Option<&'a str>,
    /// How many items of open work the activation may block.
    pub accepted_blocks: u64,
    /// No person is present, so the apply first computes what `plan` reports
    /// and refuses a package that needs one.
    pub unattended: bool,
    /// The plan the decision to apply was made from. An apply that finds the
    /// database in another state refuses.
    pub expected_plan: Option<&'a ActivationPlan>,
    /// The digest of the program that decided to apply with no person present.
    pub unattended_program: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ApplyLifecycleActivation {
    Initial,
    Successor,
    RoleChange,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ApplyLifecycleOutcome {
    pub diagnostics: Vec<registry_platform_yaml::Diagnostic>,
    pub package_digest: String,
    pub schema_fingerprint: String,
    pub change: ApplyLifecycleChange,
    /// What an activation with no person present rests on.
    pub checks: SuccessorChecks,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ApplyLifecycleChange {
    Activated(RecordedActivation),
    /// The database was at the target.
    Unchanged {
        active_activation_id: String,
        activated_at: String,
        /// The runtime file still names the package the target replaced.
        runtime_file_is_behind: bool,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RecordedActivation {
    pub activation_id: String,
    pub activation: ApplyLifecycleActivation,
    /// The open submitted Proposals of each changed Action, as the
    /// activation guard counted them.
    pub open_proposals: Vec<OpenProposalImpact>,
    /// The open import runs, counted at the same point.
    pub open_import_runs: OpenImportRunImpact,
    /// What the activation blocked.
    pub blocked_open_work: BlockedOpenWork,
    /// The outdated row policies an activation of the active package
    /// installed.
    pub repaired_row_policies: Vec<String>,
    /// Whether those row policies were all that differed.
    pub only_row_policies: bool,
    /// What startup still refuses the database for.
    pub finding: Option<String>,
}

/// An apply of the active package that reached it by another way than the
/// runtime file. It may find the database at the target, and starts no
/// activation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Repeat {
    /// `--initial` names the active package.
    Initial,
    /// `package.root` still names the package the target replaced.
    RuntimeFileBehind,
}

impl Repeat {
    /// The refusal of a repeat that would have to start an activation.
    fn refusal(self) -> ApplyLifecycleError {
        match self {
            Self::Initial => ApplyLifecycleError::AlreadyInitialized,
            Self::RuntimeFileBehind => {
                ApplyLifecycleError::Apply(MigrationError::ActivePackageMismatch)
            }
        }
    }
}

/// What `bregctl plan` reports: the activation `bregctl apply` would make,
/// after the checks it runs passed and were rolled back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PlanLifecycleOutcome {
    pub diagnostics: Vec<registry_platform_yaml::Diagnostic>,
    pub package_digest: String,
    pub database_id: String,
    pub registry_revision: String,
    pub active_package_digest: Option<String>,
    /// The candidate's sealed schema fingerprint.
    pub schema_fingerprint: String,
    /// The active package's sealed schema fingerprint, which serving checks
    /// the database against.
    pub active_schema_fingerprint: Option<String>,
    pub plan: ActivationPlan,
    pub migration: MigrationInspectionSummary,
    /// Why the planned activation needs a person; empty when it applies
    /// unattended.
    pub unattended_reasons: Vec<UnattendedReason>,
    pub checks: SuccessorChecks,
}

pub(crate) struct PlanLifecycleRequest<'a> {
    pub runtime_config: &'a Path,
    pub package: &'a Path,
    pub backups: &'a [String],
    pub expected_digest: Option<&'a str>,
    pub expected_database_id: Option<&'a str>,
}

pub(crate) fn run(
    posture: registry_platform_config::DeclaredPosture,
    request: ApplyLifecycleRequest<'_>,
) -> Result<ApplyLifecycleOutcome, ApplyLifecycleError> {
    let program;
    let planned;
    let mut checks = SuccessorChecks::default();
    let mut request = request;
    if request.unattended {
        // The plan below has no operator reference, so it would not refuse
        // this one before it reads the database.
        refuse_malformed_reference(request.operator_reference)?;
        program =
            program_digest().map_err(|error| ApplyLifecycleError::ProgramFile(error.kind()))?;
        planned = planned_unattended(posture, &request)?;
        request.expected_digest = Some(&planned.package_digest);
        request.expected_database_id = Some(&planned.database_id);
        request.expected_plan = Some(&planned.plan);
        request.unattended_program = Some(&program);
        checks = planned.checks.clone();
    }
    match execute(posture, request, LifecycleMode::Apply)? {
        Executed::Applied(mut outcome) => {
            if matches!(outcome.change, ApplyLifecycleChange::Activated(_)) {
                outcome.checks = checks;
            }
            Ok(*outcome)
        }
        Executed::Planned(_) => Err(ApplyLifecycleError::Apply(MigrationError::ApplyFailed)),
    }
}

/// The digest of the file that this program runs from.
fn program_digest() -> std::io::Result<String> {
    let mut file = std::fs::File::open(std::env::current_exe()?)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    let digest = digest.finalize();
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("sha256:{hex}"))
}

/// Computes the answer `plan` gives for this package against this database,
/// and returns that plan when it needs no person.
///
/// Threat: a deploy job runs `apply` on an answer an earlier `plan` gave for
/// another package, another active package or other open work. Enforcement:
/// the answer is computed again here, before the apply opens its audit
/// destination or writes anything, and the apply is pinned to the package and
/// the state it was computed for. Under its lock the activation binds the
/// active package again, compares the state it finds with the plan's, and
/// refuses to block any open work. An answer that rests on a trial
/// installation is tried again there. A grant lost in between, for the active
/// package or a successor, or an activation that stopped part way, therefore
/// still needs a person.
fn planned_unattended(
    posture: registry_platform_config::DeclaredPosture,
    request: &ApplyLifecycleRequest<'_>,
) -> Result<PlanLifecycleOutcome, ApplyLifecycleError> {
    let planned = plan(
        posture,
        PlanLifecycleRequest {
            runtime_config: request.runtime_config,
            package: request.package,
            backups: request.backups,
            expected_digest: request.expected_digest,
            expected_database_id: request.expected_database_id,
        },
    )?;
    if planned.unattended_reasons.is_empty() {
        Ok(planned)
    } else {
        Err(ApplyLifecycleError::NeedsAPerson(
            planned.unattended_reasons,
        ))
    }
}

/// Runs every check `run` would for the same package and runtime
/// configuration, including the database checks inside transactions it rolls
/// back, and writes nothing: no ledger entry, no maintenance state, and no
/// audit entry. It holds the apply lock while it checks, as an apply would.
pub(crate) fn plan(
    posture: registry_platform_config::DeclaredPosture,
    request: PlanLifecycleRequest<'_>,
) -> Result<PlanLifecycleOutcome, ApplyLifecycleError> {
    match execute(
        posture,
        ApplyLifecycleRequest {
            runtime_config: request.runtime_config,
            package: request.package,
            initial: false,
            backups: request.backups,
            operator_reference: None,
            expected_digest: request.expected_digest,
            expected_database_id: request.expected_database_id,
            accepted_blocks: 0,
            unattended: false,
            expected_plan: None,
            unattended_program: None,
        },
        LifecycleMode::Plan,
    )? {
        Executed::Planned(outcome) => Ok(*outcome),
        Executed::Applied(_) => Err(ApplyLifecycleError::Apply(MigrationError::ApplyFailed)),
    }
}

/// Reads what the database records about its activations, as the migration
/// role, without the apply lock. `None` means it was never activated.
///
/// It reads no package, so `package.root` may be missing: the operator needs
/// the active digest to restore it.
pub(crate) fn status(
    posture: registry_platform_config::DeclaredPosture,
    runtime_config: &Path,
) -> Result<Option<ActivationStatus>, ApplyLifecycleError> {
    if !runtime_config.is_absolute() {
        return Err(ApplyLifecycleError::RuntimeConfigPath);
    }
    let config = load_runtime_config_without_package_root(runtime_config, posture)
        .map_err(ApplyLifecycleError::RuntimeConfig)?;
    let access = DatabaseAccess::resolve(&config)?;
    access
        .runtime
        .block_on(read_activation_status(
            &access.connection,
            config.database().roles().migration(),
            access.timeouts,
        ))
        .map_err(ApplyLifecycleError::Apply)
}

enum Executed {
    Applied(Box<ApplyLifecycleOutcome>),
    Planned(Box<PlanLifecycleOutcome>),
}

struct DatabaseAccess {
    connection: ConnectionConfig,
    timeouts: ApplyTimeouts,
    runtime: tokio::runtime::Runtime,
}

impl DatabaseAccess {
    fn resolve(config: &RuntimeConfig) -> Result<Self, ApplyLifecycleError> {
        let connection = config
            .migration_database_connection_config()
            .map_err(|_| ApplyLifecycleError::DatabaseConfiguration)?;
        let timeouts = ApplyTimeouts::new(
            config.operational_timeouts().migration_lock,
            config.operational_timeouts().migration_statement,
        )
        .map_err(|_| ApplyLifecycleError::TimeoutConfiguration)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| ApplyLifecycleError::Runtime)?;
        Ok(Self {
            connection,
            timeouts,
            runtime,
        })
    }
}

/// Whether a plan reports the package as the database's first activation:
/// the database was never activated, or its initial activation is
/// unfinished, which the next `apply --initial` resumes.
fn plans_initial_activation(
    recorded: Result<Option<RecordedRegistryState>, MigrationError>,
) -> Result<bool, ApplyLifecycleError> {
    match recorded {
        Ok(None) => Ok(true),
        Ok(Some(recorded)) => Ok(!recorded.activation_applied),
        Err(error) => Err(ApplyLifecycleError::Apply(error)),
    }
}

/// Whether the package is the one the database was last activated with.
fn runs_package(recorded: &RecordedRegistryState, package_digest: &str) -> bool {
    recorded.activation_applied && recorded.identity.package_digest == package_digest
}

/// Whether the database reached the target by an activation recorded after
/// `before` was read.
fn reached_target(
    recorded: Option<&RecordedRegistryState>,
    package_digest: &str,
    before: Option<&ExpectedRegistryIdentity>,
) -> bool {
    recorded.is_some_and(|recorded| {
        recorded.ready
            && runs_package(recorded, package_digest)
            && before.is_none_or(|before| before.activation_id != recorded.identity.activation_id)
    })
}

fn refuse_malformed_reference(reference: Option<&str>) -> Result<(), ApplyLifecycleError> {
    if reference.is_some_and(|reference| !operator_reference_is_well_formed(reference)) {
        return Err(ApplyLifecycleError::Apply(
            MigrationError::OperatorReference,
        ));
    }
    Ok(())
}

fn execute(
    posture: registry_platform_config::DeclaredPosture,
    request: ApplyLifecycleRequest<'_>,
    mode: LifecycleMode,
) -> Result<Executed, ApplyLifecycleError> {
    if !request.runtime_config.is_absolute() {
        return Err(ApplyLifecycleError::RuntimeConfigPath);
    }
    if !request.package.is_absolute() {
        return Err(ApplyLifecycleError::TargetPackagePath);
    }
    let backup_arguments = parse_backup_arguments(request.backups)?;
    refuse_malformed_reference(request.operator_reference)?;
    let (config, target) = registry_breg::startup::StartupInputs::load_for_activation(
        request.runtime_config,
        posture,
        request.package,
    )
    .map_err(|error| match error {
        registry_breg::startup::StartupError::RuntimeConfig(error) => {
            ApplyLifecycleError::RuntimeConfig(error)
        }
        registry_breg::startup::StartupError::PackageRefused(error) => {
            ApplyLifecycleError::TargetPackage(error)
        }
        _ => unreachable!("activation inputs verify only configuration and the selected package"),
    })?
    .into_parts();
    // The operator's reviewed digest binds the command to one package before
    // any database authority is resolved, so a mismatch changes nothing.
    if let Some(expected) = request.expected_digest {
        if expected != target.package_digest() {
            return Err(ApplyLifecycleError::PackageDigestMismatch {
                expected: expected.to_owned(),
                found: target.package_digest().to_owned(),
            });
        }
    }
    let identity = config.identity();
    let deployment = ActivationDeployment::new(
        identity.environment(),
        identity.instance_id(),
        identity.database_id(),
    );
    // Bind the orchestration claim to the exact identity this deployment
    // carries into every activation check and write. This happens before
    // database authority is resolved or the activation audit is opened.
    if let Some(expected) = request.expected_database_id {
        if expected != deployment.database_id() {
            return Err(ApplyLifecycleError::DatabaseIdMismatch {
                expected: expected.to_owned(),
                found: deployment.database_id().to_owned(),
            });
        }
    }
    // A plan can verify delivery bindings before opening database authority.
    let planned_destinations = if mode == LifecycleMode::Plan {
        Some(
            config
                .activate_event_destinations(target.registry())
                .map_err(|error| ApplyLifecycleError::EventDestinations(error.to_string()))?,
        )
    } else {
        None
    };
    // The plan reads the activation ledger to learn whether this is the
    // first package. Apply receives that decision through --initial.
    let mut access = None;
    let initial = match mode {
        LifecycleMode::Apply => request.initial,
        LifecycleMode::Plan => {
            let resolved = DatabaseAccess::resolve(&config)?;
            let recorded = resolved.runtime.block_on(read_recorded_registry_state(
                &resolved.connection,
                &target.manifest().package_id,
                config.database().roles().migration(),
                resolved.timeouts,
            ));
            let initial = plans_initial_activation(recorded)?;
            access = Some(resolved);
            initial
        }
    };
    let current_package = if initial {
        None
    } else {
        let predecessor = config
            .load_active_predecessor_package()
            .map_err(ApplyLifecycleError::CurrentPackage)?;
        // The active package's successor plan does not govern a role change.
        if target.package_digest() != predecessor.package_digest()
            && successor_plan_is_empty_with_predecessor(&target, &predecessor)
        {
            return Err(ApplyLifecycleError::Apply(MigrationError::EmptyPlan));
        }
        Some(predecessor)
    };
    let current_history_descriptor = current_package
        .as_ref()
        .map(VerifiedPredecessorPackage::history_schema_descriptor);
    let declares_encrypted_fields = target.registry().entities().values().any(|entity| {
        entity
            .fields
            .values()
            .any(|field| field.encryption.is_some())
    });
    let field_encryption_provider = if declares_encrypted_fields {
        let provider = config
            .field_encryption()
            .provider()
            .ok_or(ApplyLifecycleError::FieldEncryptionConfiguration)?;
        Some(provider)
    } else {
        None
    };
    let field_encryption_secrets = field_encryption_provider
        .map(|_| config.secret_resolver())
        .transpose()
        .map_err(|_| ApplyLifecycleError::FieldEncryptionConfiguration)?;
    let activated_event_destinations = match planned_destinations {
        Some(destinations) => destinations,
        None => {
            let authorities = config
                .activate_review_authorities(target.registry())
                .map_err(ApplyLifecycleError::RuntimeConfig)?;
            config
                .activate_event_destinations_with_review_authorities(
                    target.registry(),
                    authorities.as_deref(),
                )
                .map_err(|error| ApplyLifecycleError::EventDestinations(error.to_string()))?
        }
    };
    let event_destination_compatibility = activated_event_destinations.compatibility_inventory();

    let DatabaseAccess {
        connection,
        timeouts,
        runtime,
    } = match access {
        Some(access) => access,
        None => DatabaseAccess::resolve(&config)?,
    };

    // A package carries no place in the apply order, so a successor is bound
    // to what the database records: the active package digest, and the
    // configured active package that must be that exact package.
    let read_recorded = || {
        runtime
            .block_on(read_recorded_registry_state(
                &connection,
                &target.manifest().package_id,
                config.database().roles().migration(),
                timeouts,
            ))
            .map_err(ApplyLifecycleError::Apply)
    };
    let runs_target =
        |recorded: &RecordedRegistryState| runs_package(recorded, target.package_digest());
    let mut repeat = None;
    let current_identity = match current_package.as_ref() {
        // The first package was activated before: an earlier `--initial`
        // finished, and its answer may have been lost.
        None if mode == LifecycleMode::Apply => {
            let recorded = read_recorded()?.filter(runs_target);
            repeat = recorded.as_ref().map(|_| Repeat::Initial);
            recorded.map(|recorded| recorded.identity)
        }
        None => None,
        Some(current_package) => {
            let recorded = read_recorded()?.ok_or(ApplyLifecycleError::Uninitialized)?;
            match bind_active_package(
                &recorded.identity,
                current_package.package_digest(),
                deployment,
            ) {
                Ok(()) => {}
                // The successor of the package the runtime file names is
                // active: an earlier apply finished before the file was
                // changed. Any other package in the file stays refused.
                Err(MigrationError::ActivePackageMismatch)
                    if runs_target(&recorded)
                        && target
                            .manifest()
                            .migration_plan
                            .from_package_digest
                            .as_deref()
                            == Some(current_package.package_digest()) =>
                {
                    repeat = Some(Repeat::RuntimeFileBehind);
                }
                Err(error) => return Err(ApplyLifecycleError::Apply(error)),
            }
            Some(recorded.identity)
        }
    };

    // Check before opening the apply audit destination or contacting review
    // authorities. The activation transaction checks again under its lock.
    if mode == LifecycleMode::Apply {
        let status = runtime
            .block_on(read_activation_status(
                &connection,
                config.database().roles().migration(),
                timeouts,
            ))
            .map_err(ApplyLifecycleError::Apply)?;
        if let Some(recorded) = status
            .as_ref()
            .and_then(ActivationStatus::active_entry)
            .map(|entry| entry.posture)
            .filter(|recorded| *recorded != posture.posture)
        {
            return Err(ApplyLifecycleError::Apply(
                MigrationError::PostureMismatch {
                    recorded,
                    declared: posture.posture,
                },
            ));
        }
    }

    // A plan appends no audit entry, so it never opens the audit destination.
    let audit = match mode {
        LifecycleMode::Apply => Some(
            runtime
                .block_on(RegistryAudit::open_companion(&config))
                .map_err(|_| ApplyLifecycleError::Audit)?,
        ),
        LifecycleMode::Plan => None,
    };
    let backup_evidence = backup_arguments
        .iter()
        .map(|backup| {
            DestructiveBackupEvidence::new(backup.binding_path.as_str(), &backup.local_path)
        })
        .collect::<Vec<_>>();
    // Applying the active package again is a role change: the library answers
    // that nothing changed when the database is at the target.
    let role_change = current_identity
        .as_ref()
        .is_some_and(|current| current.package_digest == target.package_digest());
    let precondition = match current_identity.as_ref() {
        None => ApplyPrecondition::InitialActivation,
        Some(current) if role_change => ApplyPrecondition::RoleChange { current },
        Some(current) => ApplyPrecondition::Successor { current },
    };
    let roles = ApplyRoles::new(
        config.database().roles().migration(),
        config.database().roles().runtime(),
    );
    let mut apply = match audit {
        Some(audit) => ApplyVerifiedPackageRequest::new(
            &connection,
            &target,
            deployment,
            precondition,
            roles,
            timeouts,
            audit,
        ),
        None => ApplyVerifiedPackageRequest::plan(
            &connection,
            &target,
            deployment,
            precondition,
            roles,
            timeouts,
        ),
    }
    .with_destructive_backup_evidence(&backup_evidence)
    .with_event_destination_compatibility_inventory(&event_destination_compatibility)
    .with_event_destinations(&activated_event_destinations)
    .with_accepted_blocks(request.accepted_blocks);
    if let Some(reference) = request.operator_reference {
        apply = apply.with_operator_reference(reference);
    }
    if let Some(plan) = request.expected_plan {
        apply = apply.with_expected_plan(plan);
    }
    if let Some(digest) = request.unattended_program {
        apply = apply.with_unattended_program(digest);
    }
    if repeat.is_some() {
        apply = apply.only_unchanged();
    } else {
        if let Some(package) = current_package.as_ref() {
            apply = apply.with_verified_predecessor(package);
        }
        if let Some(descriptor) = current_history_descriptor.as_ref() {
            apply = apply.with_predecessor_history_descriptor(descriptor);
        }
    }
    let refusal = |error| match (error, repeat) {
        (MigrationError::NotAtTarget, Some(repeat)) => repeat.refusal(),
        (error, _) => ApplyLifecycleError::Apply(error),
    };
    if let (Some(provider), Some(secrets)) =
        (field_encryption_provider, field_encryption_secrets.as_ref())
    {
        apply = apply.with_field_encryption_key_source(AppliedFieldEncryptionKeySource::new(
            provider, secrets,
        ));
    }
    let diagnostics = config.posture_report().diagnostics(request.runtime_config);
    if mode == LifecycleMode::Plan {
        let plan = runtime
            .block_on(plan_verified_package(apply))
            .map_err(refusal)?;
        let migration = target
            .migration_summary()
            .map_err(ApplyLifecycleError::TargetPackage)?;
        let unattended_reasons = unattended_reasons(&plan, &target, current_package.as_ref());
        let checks = SuccessorChecks::of(
            &plan,
            &target,
            current_package.as_ref(),
            &unattended_reasons,
        );
        return Ok(Executed::Planned(Box::new(PlanLifecycleOutcome {
            diagnostics,
            package_digest: target.package_digest().to_owned(),
            database_id: deployment.database_id().to_owned(),
            registry_revision: target.registry().revision().to_owned(),
            active_schema_fingerprint: match current_identity.as_ref() {
                Some(_) if role_change => Some(target.manifest().schema_fingerprint.clone()),
                _ => current_package
                    .as_ref()
                    .map(|active| active.schema_fingerprint().to_owned()),
            },
            active_package_digest: current_identity.map(|current| current.package_digest),
            schema_fingerprint: target.manifest().schema_fingerprint.clone(),
            plan,
            migration,
            unattended_reasons,
            checks,
        })));
    }
    let apply = apply.with_index_preparation_observer(std::sync::Arc::new(|event| {
        use registry_breg::migration::IndexPreparationEvent as Event;
        match event {
            Event::DroppingAbandoned { index_name } => {
                eprintln!("dropping abandoned prepared index {index_name}");
            }
            Event::DroppedAbandoned { index_name } => {
                eprintln!("dropped abandoned prepared index {index_name}");
            }
            Event::DroppingInvalid { index_name } => {
                eprintln!("dropping invalid index {index_name} before rebuilding");
            }
            Event::ReusingPrepared { index_name } => {
                eprintln!("reusing prepared index {index_name}");
            }
            Event::Building {
                index_name,
                table_name,
                unique,
            } => {
                eprintln!("building index {index_name} on {table_name} concurrently");
                if unique {
                    eprintln!(
                        "index {index_name} is unique: PostgreSQL refuses repeated values from now on, before the package is active. If this apply is interrupted, rerun it, or remove the index with `{}` as the migration role",
                        registry_breg::postgres::drop_index_statement(&index_name)
                    );
                }
            }
            Event::Progress {
                index_name,
                phase,
                blocks_done,
                blocks_total,
                tuples_done,
                tuples_total,
                waiting_sessions,
                oldest_transaction_seconds,
            } => {
                if let (Some(sessions), Some(age)) = (waiting_sessions, oldest_transaction_seconds)
                {
                    eprintln!(
                        "index {index_name}: {phase} ({sessions} waiting session(s), oldest transaction {age}s)"
                    );
                } else {
                    eprintln!(
                        "index {index_name}: {phase} (blocks {blocks_done}/{blocks_total}, tuples {tuples_done}/{tuples_total})"
                    );
                }
            }
            Event::Built { index_name } => {
                eprintln!("prepared index {index_name}");
            }
            Event::Failed { index_name } => {
                eprintln!("failed preparing index {index_name}");
            }
            Event::DroppedFailedUnique { index_name } => {
                eprintln!(
                    "dropped the unfinished unique index {index_name}; it refuses no values"
                );
            }
            Event::LeftFailedUnique { index_name } => {
                eprintln!(
                    "the unfinished unique index {index_name} could not be dropped and may still refuse repeated values; run `{}` as the migration role, or rerun bregctl apply",
                    registry_breg::postgres::drop_index_statement(&index_name)
                );
            }
        }
    }));
    let outcome = match runtime.block_on(apply_verified_package_with_report(apply)) {
        Ok(outcome) => outcome,
        // Another apply may have activated the target, or this one did and
        // only its last step failed. The database says which package is
        // active now.
        Err(MigrationError::ApplyFailed) => {
            let recorded = read_recorded().ok().flatten();
            return Err(
                if reached_target(
                    recorded.as_ref(),
                    target.package_digest(),
                    current_identity.as_ref(),
                ) {
                    ApplyLifecycleError::AlreadyAtTarget
                } else {
                    ApplyLifecycleError::Apply(MigrationError::ApplyFailed)
                },
            );
        }
        Err(error) => return Err(refusal(error)),
    };
    let (identity, change) = match outcome {
        ApplyOutcome::Activated(AppliedActivation {
            identity,
            open_proposals,
            open_import_runs,
            blocked_open_work,
            repaired_row_policies,
            only_row_policies,
            finding,
        }) => {
            let change = ApplyLifecycleChange::Activated(RecordedActivation {
                activation_id: identity.activation_id.clone(),
                activation: if initial {
                    ApplyLifecycleActivation::Initial
                } else if role_change {
                    ApplyLifecycleActivation::RoleChange
                } else {
                    ApplyLifecycleActivation::Successor
                },
                open_proposals,
                open_import_runs,
                blocked_open_work,
                repaired_row_policies,
                only_row_policies,
                finding,
            });
            (identity, change)
        }
        ApplyOutcome::Unchanged(UnchangedActivation {
            identity,
            activated_at,
        }) => {
            let change = ApplyLifecycleChange::Unchanged {
                active_activation_id: identity.activation_id.clone(),
                activated_at,
                runtime_file_is_behind: repeat == Some(Repeat::RuntimeFileBehind),
            };
            (identity, change)
        }
    };
    Ok(Executed::Applied(Box::new(ApplyLifecycleOutcome {
        diagnostics,
        package_digest: identity.package_digest,
        schema_fingerprint: identity.schema_fingerprint,
        change,
        checks: SuccessorChecks::default(),
    })))
}

struct BackupArgument {
    binding_path: String,
    local_path: PathBuf,
}

fn parse_backup_arguments(values: &[String]) -> Result<Vec<BackupArgument>, ApplyLifecycleError> {
    values
        .iter()
        .map(|value| {
            let (binding_path, local_path) = value
                .split_once('=')
                .ok_or(ApplyLifecycleError::BackupArgument)?;
            let local_path = PathBuf::from(local_path);
            if binding_path.is_empty()
                || binding_path.starts_with('/')
                || binding_path.contains("..")
                || !local_path.is_absolute()
            {
                return Err(ApplyLifecycleError::BackupArgument);
            }
            Ok(BackupArgument {
                binding_path: binding_path.to_owned(),
                local_path,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_arguments_are_closed_and_require_an_absolute_local_file() {
        let parsed = parse_backup_arguments(&["migrations/backup.json=/tmp/backup.bin".to_owned()])
            .expect("one closed backup binding parses");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].binding_path, "migrations/backup.json");
        assert_eq!(parsed[0].local_path, Path::new("/tmp/backup.bin"));

        for refused in [
            "migrations/backup.json",
            "../backup.json=/tmp/backup.bin",
            "/backup.json=/tmp/backup.bin",
            "migrations/backup.json=relative.bin",
        ] {
            assert!(parse_backup_arguments(&[refused.to_owned()]).is_err());
        }
    }

    /// A failed apply says that the database is at the target only when an
    /// activation of the target finished meanwhile.
    #[test]
    fn a_failed_apply_names_a_target_that_another_activation_reached() {
        let state = |package: &str, activation: &str, ready| RecordedRegistryState {
            posture: registry_platform_config::Posture::Production,
            identity: ExpectedRegistryIdentity {
                package_id: "registry".to_owned(),
                database_id: "database".to_owned(),
                package_digest: package.to_owned(),
                activation_id: activation.to_owned(),
                schema_fingerprint: "sha256:schema".to_owned(),
            },
            ready,
            activation_applied: true,
        };
        let before = state("sha256:active", "first", true).identity;
        let reached = |recorded: Option<&RecordedRegistryState>,
                       before: Option<&ExpectedRegistryIdentity>| {
            reached_target(recorded, "sha256:target", before)
        };
        let done = state("sha256:target", "second", true);
        assert!(reached(Some(&done), Some(&before)));
        assert!(reached(Some(&done), None));
        assert!(!reached(Some(&done), Some(&done.identity)));
        assert!(!reached(
            Some(&state("sha256:target", "second", false)),
            Some(&before)
        ));
        assert!(!reached(
            Some(&state("sha256:active", "first", true)),
            Some(&before)
        ));
        assert!(!reached(None, Some(&before)));
    }

    #[test]
    fn the_program_digest_covers_the_whole_file_that_runs() {
        let file = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(
            program_digest().unwrap(),
            registry_platform_config::sha256_uri(&file)
        );
    }

    #[test]
    fn a_plan_is_initial_until_the_ledger_records_an_applied_activation() {
        let recorded = |activation_applied| {
            Ok(Some(RecordedRegistryState {
                posture: registry_platform_config::Posture::Production,
                identity: registry_breg::postgres::ExpectedRegistryIdentity {
                    package_id: "registry".to_owned(),
                    database_id: "database".to_owned(),
                    package_digest: "sha256:package".to_owned(),
                    activation_id: "00000000-0000-4000-8000-000000000001".to_owned(),
                    schema_fingerprint: "sha256:schema".to_owned(),
                },
                ready: false,
                activation_applied,
            }))
        };
        assert!(plans_initial_activation(Ok(None)).expect("never activated"));
        assert!(plans_initial_activation(recorded(false)).expect("unfinished initial"));
        assert!(!plans_initial_activation(recorded(true)).expect("activated"));
        assert!(matches!(
            plans_initial_activation(Err(MigrationError::UnrecognizedDatabase)),
            Err(ApplyLifecycleError::Apply(
                MigrationError::UnrecognizedDatabase
            ))
        ));
        assert!(matches!(
            plans_initial_activation(Err(MigrationError::ApplyFailed)),
            Err(ApplyLifecycleError::Apply(MigrationError::ApplyFailed))
        ));
    }
}
