// SPDX-License-Identifier: Apache-2.0
//! Whether a planned activation applies with no person present.
//!
//! Threat: a deploy job that applies every pending plan applies an access or
//! disclosure change, a table lock during working hours, or an engine schema
//! change nobody read. Enforcement: the answer is derived only from the
//! verified candidate, the verified active package and the plan the database
//! checks produced, never from a caller's flag. It is "yes" only when no
//! reason is found, and every compiler change code has to be decided here
//! before it can answer "yes". A successor that no listed change sends to a
//! person still answers "yes" only when every generated statement has a shape
//! this module recognises as safe and every governed model difference is one
//! an unattended change makes. Anything else is not recognised and needs a
//! person.
//!
//! When the two packages come from different compiler releases, the listed
//! changes only cover what this release compares, so every packaged file has
//! to be the same too, apart from the few roles
//! [`may_differ_across_releases`] lists. A [`release_step`] can name an engine
//! table that this release adds. It helps only a package whose features all
//! have a request in the upgrade rehearsal, because another difference can be
//! in how the release behaves.
//!
//! What the engine changes by itself no list explains, so the database answers
//! it: a [`SuccessorTrial`] installs the successor and rolls it back. A plan
//! makes a trial only when nothing else needs a person, because it holds the
//! registry's locks. Every combination ends in a trial, in a reason, or in a
//! refusal of the command:
//!
//! | Activation | Active package | Trial | Without a trial |
//! |---|---|---|---|
//! | initial | none | no | `initial-activation` |
//! | resumed, of any kind | any | no | `interrupted-activation` |
//! | the active package again, other roles or a lost grant | any | no | `role-mode-change` |
//! | the active package again, only row policies | built by this release | no | none, applies unattended |
//! | none pending | any | no | none, or `package-not-servable` |
//! | successor that another release built | any | no | `built-by-another-release` |
//! | successor without a verified active package | not read | no | `unclassified-change` |
//! | successor over a foreign instance claim or role attribute | any | no | `package-not-servable` |
//! | successor over another catalog or a lost grant | built by this release | no | `package-not-servable` |
//! | successor over another catalog or a lost grant | built by another release | no | the command, because the begin refuses |
//! | successor with a listed change or a statement | built by this release | no | the reason of the change, or none |
//! | successor with a listed change or a statement | built by another release | no | `package-file-changed` |
//! | successor with the same model and tables | built by this release | no | the command, because the plan is empty |
//! | successor with another model that no listed change explains | built by this release | no | `unclassified-change` |
//! | successor that differs only in digests of the model | built by this release | yes | |
//! | successor without a listed change, other fingerprint | built by this release | no | `engine-schema-change` |
//! | successor, same files and fingerprint | built by another release | yes | |
//! | successor, same files, a [`release_step`] names the added tables | built by another release | yes | |
//! | the same, with a feature that no request covers | built by another release | no | `feature-not-proven` |
//! | successor with another file | built by another release | no | `package-file-changed` |
//! | successor with another file or fingerprint and no [`release_step`] | built by another release | no | `release-not-proven` |
//!
//! The PostgreSQL major version and the role mode decide only whether a
//! [`release_step`] holds. The trial itself is the same for all of them.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{json, Value};

use crate::generated_ddl::{DdlStatement, DdlStatementKind};
use crate::member_coverage::{features, unproven_members};
use crate::migration::{ActivationPlan, PlannedActivation};
use crate::model::{CompiledActionExecution, CompiledActionInventory};
use crate::open_work_report::{
    unfinished_hook_answers, OpenHookAnswers, OpenImportRunImpact, OpenProposalImpact,
};
use crate::package::{
    CompiledRegistryChange, CompiledRegistryChangeClass, CompiledRegistryChangeCode, PackageFile,
    PackageFileRole, VerifiedPackage, VerifiedPredecessorPackage,
};
use crate::postgres::{
    CatalogDifference, EngineTable, TrialFailure, TrialInstallation, TrialNotRun,
};
use crate::release_steps::{release_step, NamedTable, ReleaseStep};
use crate::tooling::locks_or_rewrites_a_table;

/// One reason a planned activation needs a person. The code is stable, the
/// path names the plan report member that shows the cause, and the message
/// carries no record value.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct UnattendedReason {
    pub code: &'static str,
    pub path: &'static str,
    pub message: String,
}

impl UnattendedReason {
    fn new(condition: &'static str, path: &'static str, message: impl Into<String>) -> Self {
        Self {
            code: condition,
            path,
            message: message.into(),
        }
    }
}

/// What the database says about a successor that nothing else sends to a
/// person.
///
/// Threat: an apply with no person present installs an engine change, or a
/// change that only this database makes of it, and nobody read it.
/// Enforcement: the installation runs before the answer is given and is rolled
/// back, and [`unattended_reasons`] answers "yes" for `Passed` alone.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum SuccessorTrial {
    /// There was no trial.
    #[default]
    NotTried,
    /// The installation changes only what this release names.
    Passed,
    /// Everything that was found, by a check before the trial or by the trial.
    Failed(Vec<UnattendedReason>),
    /// The trial ended before its last check, so it says nothing.
    NotFinished(UnattendedReason),
}

const INITIAL_ACTIVATION: &str = "breg.unattended.initial-activation";
const ROLE_MODE_CHANGE: &str = "breg.unattended.role-mode-change";
const INTERRUPTED_ACTIVATION: &str = "breg.unattended.interrupted-activation";
const PACKAGE_NOT_SERVABLE: &str = "breg.unattended.package-not-servable";
const REVIEWED_MIGRATION: &str = "breg.unattended.reviewed-migration";
const ACCESS_OR_DISCLOSURE_CHANGE: &str = "breg.unattended.access-or-disclosure-change";
const DATA_BACKFILL_REQUIRED: &str = "breg.unattended.data-backfill-required";
const DESTRUCTIVE_OR_IRREVERSIBLE: &str = "breg.unattended.destructive-or-irreversible";
const UNSUPPORTED_CHANGE: &str = "breg.unattended.unsupported-change";
const LOCK_OR_REWRITE_RISK: &str = "breg.unattended.lock-or-rewrite-risk";
const RECORD_TYPE_ADDED: &str = "breg.unattended.record-type-added";
const ENGINE_SCHEMA_CHANGE: &str = "breg.unattended.engine-schema-change";
const TIMER_CHANGE: &str = "breg.unattended.timer-change";
const STATISTICAL_RELEASE_HIDDEN: &str = "breg.unattended.statistical-release-hidden";
const UNCLASSIFIED_CHANGE: &str = "breg.unattended.unclassified-change";
const DERIVED_SQL_CHANGED: &str = "breg.unattended.derived-sql-changed";
const TIMEZONE_CHANGED: &str = "breg.unattended.timezone-changed";
const FROZEN_PROPOSALS_AFFECTED: &str = "breg.unattended.frozen-proposals-affected";
const OPEN_IMPORT_RUNS_AFFECTED: &str = "breg.unattended.open-import-runs-affected";
const OPEN_HOOK_ANSWERS_REFUSED: &str = "breg.unattended.open-hook-answers-refused";
const UNRECOGNISED_STATEMENT: &str = "breg.unattended.unrecognised-statement";
const PACKAGE_FILE_CHANGED: &str = "breg.unattended.package-file-changed";
const RELEASE_NOT_PROVEN: &str = "breg.unattended.release-not-proven";
const FEATURE_NOT_PROVEN: &str = "breg.unattended.feature-not-proven";
const SYSTEM_GRANT_CHANGED: &str = "breg.unattended.system-grant-changed";
const BUILT_BY_ANOTHER_RELEASE: &str = "breg.unattended.built-by-another-release";
const ENGINE_GRANTS_CHANGED: &str = "breg.unattended.engine-grants-changed";
const TEXT_SORTING_CHANGED: &str = "breg.unattended.text-sorting-changed";
const TRIAL_NOT_FINISHED: &str = "breg.unattended.trial-not-finished";

/// The plan report member that shows what a trial installation found.
const TRIAL: &str = "trialInstallation";

/// The reasons the activation `plan` describes needs a person, in a stable
/// order without duplicates. An empty list means it applies unattended.
///
/// `active` is the verified active package, absent only for an initial
/// activation.
#[must_use]
pub fn unattended_reasons(
    plan: &ActivationPlan,
    candidate: &VerifiedPackage,
    active: Option<&VerifiedPredecessorPackage>,
) -> Vec<UnattendedReason> {
    let mut reasons = reasons_without_a_trial(plan, candidate, active);
    if active.is_some_and(|active| NeededTrial::after(&reasons, plan, candidate, active).is_some())
    {
        match &plan.trial {
            SuccessorTrial::Passed => reasons.retain(|reason| reason.code != ENGINE_SCHEMA_CHANGE),
            SuccessorTrial::Failed(found) => reasons.extend(found.iter().cloned()),
            SuccessorTrial::NotFinished(reason) => reasons.push(reason.clone()),
            SuccessorTrial::NotTried => reasons.push(UnattendedReason::new(
                TRIAL_NOT_FINISHED,
                TRIAL,
                "the plan holds no trial installation. Run `bregctl plan` with this package again",
            )),
        }
    }
    reasons.sort();
    reasons.dedup();
    reasons
}

/// What the answer for a successor rests on. The reasons of
/// [`unattended_reasons`] say what a person looks at, and this says what was
/// compared and tried. It holds names of this release and no value of the
/// project.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SuccessorChecks {
    /// Present when another release built the active package and every packaged
    /// file is the same, apart from the files that belong to one activation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_rebuild: Option<ReleaseRebuild>,
    /// What this release itself changes, as far as it names it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub release_differences: Vec<ReleaseDifference>,
    /// Present for every successor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trial_installation: Option<TrialReport>,
}

/// This release built the package of another one again.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseRebuild {
    /// The release that the active package names as its builder. Nothing
    /// proves that name.
    pub active_release: Option<String>,
    pub release: &'static str,
    /// Whether both packages name the same schema fingerprint.
    pub same_schema: bool,
    /// Whether an upgrade rehearsal ran between these releases on this
    /// PostgreSQL major version and with this role mode.
    pub release_step: RehearsedStep,
    pub postgres_major: u16,
    pub role_mode: &'static str,
    /// The features of the project that no request of the upgrade rehearsal
    /// covers. They are a reason only when the release itself changes
    /// something.
    pub features_without_request: Vec<String>,
}

/// Whether [`release_step`] knows the way from one release to another.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RehearsedStep {
    Rehearsed,
    NotRehearsed,
}

/// One difference that this release names.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseDifference {
    pub id: &'static str,
    pub reason: &'static str,
}

impl From<&NamedTable> for ReleaseDifference {
    fn from(named: &NamedTable) -> Self {
        Self {
            id: named.id,
            reason: named.reason,
        }
    }
}

/// The trial installation of a successor, as a report shows it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TrialReport {
    pub outcome: TrialOutcome,
    /// Why there was no trial. The reasons tell what a trial found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<&'static str>,
    /// How long the trial held the locks of the registry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub milliseconds: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrialOutcome {
    Passed,
    Failed,
    /// The trial ended before its last check.
    NotFinished,
    NotRun,
}

impl TrialReport {
    /// `reasons` is the answer that [`unattended_reasons`] gives for `plan`.
    fn of(plan: &ActivationPlan, reasons: &[UnattendedReason]) -> Self {
        let (outcome, why) = match &plan.trial {
            SuccessorTrial::Passed => (TrialOutcome::Passed, None),
            SuccessorTrial::Failed(found) if found.iter().any(|reason| reason.path == TRIAL) => {
                (TrialOutcome::Failed, None)
            }
            SuccessorTrial::Failed(_) => (
                TrialOutcome::NotRun,
                Some("a check before it already needs a person"),
            ),
            SuccessorTrial::NotFinished(_) => (TrialOutcome::NotFinished, None),
            SuccessorTrial::NotTried if reasons.is_empty() => (
                TrialOutcome::NotRun,
                Some("one release built both packages, and the plan lists every change"),
            ),
            SuccessorTrial::NotTried => (
                TrialOutcome::NotRun,
                Some("other reasons already need a person"),
            ),
        };
        Self {
            outcome,
            why,
            milliseconds: plan
                .trial_time
                .map(|time| u64::try_from(time.as_millis()).unwrap_or(u64::MAX)),
        }
    }
}

impl SuccessorChecks {
    /// What the answer `reasons` rests on, which [`unattended_reasons`] gave
    /// for the same activation. An activation without a successor has no such
    /// checks.
    #[must_use]
    pub fn of(
        plan: &ActivationPlan,
        candidate: &VerifiedPackage,
        active: Option<&VerifiedPredecessorPackage>,
        reasons: &[UnattendedReason],
    ) -> Self {
        if plan.activation != PlannedActivation::Successor {
            return Self::default();
        }
        let mut checks = Self {
            trial_installation: Some(TrialReport::of(plan, reasons)),
            ..Self::default()
        };
        let Some(active) = active.filter(|active| active.crosses_compiler_release(candidate))
        else {
            return checks;
        };
        let compared = ReleaseComparison::of(plan, candidate, active);
        checks.release_rebuild = compared.changed_files.is_empty().then(|| ReleaseRebuild {
            active_release: active.compiler_release().map(str::to_owned),
            release: env!("CARGO_PKG_VERSION"),
            same_schema: compared.same_schema,
            release_step: rehearsed_step(plan, active),
            postgres_major: plan.postgres_major,
            role_mode: plan.role_mode,
            features_without_request: unproven_features(active),
        });
        checks.release_differences = compared.differences();
        checks
    }
}

fn rehearsed_step(plan: &ActivationPlan, active: &VerifiedPredecessorPackage) -> RehearsedStep {
    match release_step(
        active.compiler_release(),
        plan.postgres_major,
        plan.role_mode,
    ) {
        Some(_) => RehearsedStep::Rehearsed,
        None => RehearsedStep::NotRehearsed,
    }
}

/// The trial of an activation with no person present, as its audit request
/// names it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecordedTrial {
    Passed,
    NotNeeded,
    /// The activation is refused before the trial.
    NotRun,
}

/// What the audit request of an activation says when no person was present:
/// which program decided it, and what the answer rests on. It names releases,
/// differences, results and a number. No name and no value of the project or of
/// the deployment is in it. What only a rebuild compares is left out for every
/// other activation.
pub(crate) fn unattended_record(
    plan: &ActivationPlan,
    candidate: &VerifiedPackage,
    active: Option<&VerifiedPredecessorPackage>,
    program_digest: &str,
    trial: RecordedTrial,
) -> Value {
    // Only the active package itself has no predecessor beside it.
    let (active_release, files_are_equal) = match active {
        Some(active) => (
            active.compiler_release(),
            package_file_reasons(active.files(), &candidate.manifest().files).is_empty(),
        ),
        None => (candidate.manifest().compiler.release.as_deref(), true),
    };
    let mut record = json!({
        "activeRelease": active_release,
        "release": env!("CARGO_PKG_VERSION"),
        "programDigest": program_digest,
        "packageFiles": if files_are_equal { "equal" } else { "changed" },
        "trialInstallation": match trial {
            RecordedTrial::Passed => "passed",
            RecordedTrial::NotNeeded => "not-needed",
            RecordedTrial::NotRun => "not-run",
        },
    });
    let checks = SuccessorChecks::of(plan, candidate, active, &[]);
    if let Some(rebuild) = checks.release_rebuild {
        record["releaseStep"] = json!(rebuild.release_step);
        record["featuresWithoutRequest"] = json!(rebuild.features_without_request.len());
    }
    if !checks.release_differences.is_empty() {
        record["differences"] = checks
            .release_differences
            .iter()
            .map(|difference| difference.id)
            .collect();
    }
    record
}

/// The trial that a successor needs before it applies unattended.
pub(crate) struct NeededTrial {
    /// The engine tables that explain the difference of the two schema
    /// fingerprints. There are none when the fingerprints agree.
    pub(crate) engine_tables: Vec<EngineTable<'static>>,
    crosses_release: bool,
}

impl NeededTrial {
    /// The trial the activation `plan` describes needs, or `None` when it
    /// needs none or something else needs a person.
    pub(crate) fn of(
        plan: &ActivationPlan,
        candidate: &VerifiedPackage,
        active: &VerifiedPredecessorPackage,
    ) -> Option<Self> {
        let reasons = reasons_without_a_trial(plan, candidate, Some(active));
        Self::after(&reasons, plan, candidate, active)
    }

    fn after(
        reasons: &[UnattendedReason],
        plan: &ActivationPlan,
        candidate: &VerifiedPackage,
        active: &VerifiedPredecessorPackage,
    ) -> Option<Self> {
        let migration = &candidate.manifest().migration_plan;
        if plan.activation != PlannedActivation::Successor
            || !migration.changes.is_empty()
            || !migration.statements.is_empty()
            || reasons
                .iter()
                .any(|reason| reason.code != ENGINE_SCHEMA_CHANGE)
        {
            return None;
        }
        let engine_tables = if reasons.is_empty() {
            Vec::new()
        } else {
            release_step(
                active.compiler_release(),
                plan.postgres_major,
                plan.role_mode,
            )?
            .engine_tables()
        };
        Some(Self {
            engine_tables,
            crosses_release: active.crosses_compiler_release(candidate),
        })
    }

    /// Compares the register revision that the ledger holds for the active
    /// package with the one of the candidate. The revision covers generated
    /// files that no package holds. Within one release another revision is what
    /// makes the candidate a successor.
    pub(crate) fn revision_reason(
        &self,
        candidate: &VerifiedPackage,
        recorded: &str,
    ) -> Option<UnattendedReason> {
        let same = !self.crosses_release || candidate.registry().revision() == recorded;
        (!same).then(|| {
            UnattendedReason::new(
                PACKAGE_FILE_CHANGED,
                "registryRevision",
                "every packaged file is the same, but the register revision that the database holds for the active package is not the one this release computes for it. The revision also covers `generated/action-contracts.json` and its schema, which are not in the package. A person writes both with `bregctl generate actions`, once with the release that built the active package and once with this one, and compares them first",
            )
        })
    }
}

/// The reason for text sorting orders whose version is not the one the server
/// sorts by.
pub(crate) fn text_sorting_reason(outdated: &[String]) -> Option<UnattendedReason> {
    (!outdated.is_empty()).then(|| {
        UnattendedReason::new(
            TEXT_SORTING_CHANGED,
            "databaseId",
            format!(
                "the server now sorts text in another way than when this database recorded it: {}. An index that was built before can miss Records. An administrator rebuilds the indexes that use it with `REINDEX`, then runs `ALTER DATABASE ... REFRESH COLLATION VERSION` for the database default, or `ALTER COLLATION ... REFRESH VERSION` for a collation. Then run `bregctl plan` again",
                outdated.join(", ")
            ),
        )
    })
}

impl From<TrialInstallation> for SuccessorTrial {
    fn from(outcome: TrialInstallation) -> Self {
        match outcome {
            TrialInstallation::Passed => Self::Passed,
            TrialInstallation::Failed(failures) => {
                let refused = failures.iter().any(|failure| {
                    matches!(
                        failure,
                        TrialFailure::Refused(_) | TrialFailure::TablesExist { .. }
                    )
                });
                Self::Failed(
                    failures
                        .iter()
                        .map(|failure| trial_failure_reason(failure, refused))
                        .collect(),
                )
            }
            TrialInstallation::NotRun(reason) => Self::NotFinished(trial_not_run_reason(reason)),
        }
    }
}

/// `refused` says whether an apply would stop where the trial did, for this
/// failure or for another one.
fn trial_failure_reason(failure: &TrialFailure, refused: bool) -> UnattendedReason {
    let (code, found) = match failure {
        TrialFailure::Refused(error) => (ENGINE_SCHEMA_CHANGE, format!("was refused: {error}")),
        TrialFailure::TablesExist { tables } => (
            ENGINE_SCHEMA_CHANGE,
            format!(
                "found engine tables that no activation added: {}",
                tables.join(", ")
            ),
        ),
        TrialFailure::TableDefinition {
            table,
            measured: Some(_),
        } => (
            ENGINE_SCHEMA_CHANGE,
            format!(
                "adds the engine table `{table}` with other columns, rules or grants than this release names"
            ),
        ),
        TrialFailure::TableDefinition {
            table,
            measured: None,
        } => (
            ENGINE_SCHEMA_CHANGE,
            format!("does not add the engine table `{table}`, which this release names"),
        ),
        TrialFailure::RowsWritten { table } => (
            ENGINE_SCHEMA_CHANGE,
            format!("writes other rows to `{table}` than an activation records"),
        ),
        TrialFailure::TableInUse { table } => (
            ENGINE_SCHEMA_CHANGE,
            format!("adds an object that depends on the engine table `{table}`"),
        ),
        TrialFailure::Changed(CatalogDifference { part, object }) => (
            if grants_access(part) {
                ENGINE_GRANTS_CHANGED
            } else {
                ENGINE_SCHEMA_CHANGE
            },
            format!("changes the {part} of `{object}`, which this release does not name"),
        ),
    };
    let next = if refused {
        "Do not apply this package: an apply would stop at the same point, and can leave the registry in maintenance. A person corrects the cause, then runs `bregctl plan` again"
    } else {
        "A person finds out what in this database causes it, for example an event trigger or default privileges, and decides whether to run `bregctl apply` without `--unattended`"
    };
    UnattendedReason::new(
        code,
        TRIAL,
        format!("a trial installation, which was rolled back, {found}. {next}"),
    )
}

/// Whether this part of the catalog says who may use an object.
fn grants_access(part: &str) -> bool {
    matches!(part, "grant" | "default privileges" | "membership")
}

fn trial_not_run_reason(reason: TrialNotRun) -> UnattendedReason {
    const AGAIN: &str =
        "Run the same command again at a quiet time. If it says this again, a person looks";
    let (why, next) = match reason {
        TrialNotRun::LockWait => (
            "another session held a lock that it needs, for example a running backup or a long report",
            "Run the same command again when that session has ended. If it says this again, a person looks",
        ),
        TrialNotRun::Deadline => ("it took longer than it may", AGAIN),
        TrialNotRun::SessionLost => ("its database session ended", AGAIN),
        TrialNotRun::RowsNotCounted => (
            "PostgreSQL does not count the rows it writes",
            "Turn on the PostgreSQL setting `track_counts` for the migration role, then run the same command again",
        ),
    };
    UnattendedReason::new(
        TRIAL_NOT_FINISHED,
        TRIAL,
        format!(
            "the trial installation did not finish, because {why}. It was rolled back and says nothing about the change. {next}"
        ),
    )
}

/// The reasons that the packages and the plan give before a trial. A schema
/// fingerprint that a trial can explain is still one of them.
fn reasons_without_a_trial(
    plan: &ActivationPlan,
    candidate: &VerifiedPackage,
    active: Option<&VerifiedPredecessorPackage>,
) -> Vec<UnattendedReason> {
    let mut reasons = Vec::new();
    if plan.resumes_activation_id.is_some() {
        reasons.push(UnattendedReason::new(
            INTERRUPTED_ACTIVATION,
            "resumesActivationId",
            "apply would resume an activation an earlier apply left unfinished; a person checks why it stopped",
        ));
    }
    match plan.activation {
        PlannedActivation::Initial => reasons.push(UnattendedReason::new(
            INITIAL_ACTIVATION,
            "activation",
            "the database has no active package; its first activation is a person's decision",
        )),
        // Installing the row policies this release computes for the active
        // package changes no contract, role or grant.
        PlannedActivation::RoleChange if plan.only_row_policies => {
            blocked_proposal_reasons(&plan.open_proposals, &mut reasons);
            blocked_import_run_reason(&plan.open_import_runs, &mut reasons);
            open_hook_answer_reason(&plan.open_hook_answers, &mut reasons);
        }
        PlannedActivation::RoleChange => reasons.push(UnattendedReason::new(
            ROLE_MODE_CHANGE,
            "activation",
            "apply would activate the active package again to change its database roles or restore its runtime grants",
        )),
        PlannedActivation::AlreadyActive => {}
        PlannedActivation::Successor => {
            successor_reasons(plan, candidate, active, &mut reasons);
        }
    }
    if let Some(finding) = &plan.active_catalog_finding {
        reasons.push(UnattendedReason::new(
            PACKAGE_NOT_SERVABLE,
            "activePackageDigest",
            format!(
                "the database is not in the state this release serves the active package from: {finding}"
            ),
        ));
    }
    reasons
}

fn successor_reasons(
    plan: &ActivationPlan,
    candidate: &VerifiedPackage,
    active: Option<&VerifiedPredecessorPackage>,
    reasons: &mut Vec<UnattendedReason>,
) {
    let found_before = reasons.len();
    let migration_plan = &candidate.manifest().migration_plan;
    if !migration_plan.reviewed_descriptors.is_empty()
        || candidate.reviewed_migration_plan().is_some()
        || !plan.required_backups.is_empty()
    {
        reasons.push(UnattendedReason::new(
            REVIEWED_MIGRATION,
            "migration.reviewedMigrations",
            "the package carries reviewed migrations, which a person runs",
        ));
    }
    for change in &migration_plan.changes {
        if let Some(reason) = change_reason(candidate, change) {
            reasons.push(reason);
        }
    }
    if migration_plan.changes.is_empty() && !migration_plan.statements.is_empty() {
        reasons.push(UnattendedReason::new(
            UNCLASSIFIED_CHANGE,
            "migration.generatedStatementCount",
            "the package generates statements that no listed change explains",
        ));
    }
    // This release installs its own engine schema, grants and policies, so its
    // answer holds only for a package it built itself.
    let candidate_release = candidate.manifest().compiler.release.as_deref();
    if !candidate.built_by_this_release() {
        reasons.push(UnattendedReason::new(
            BUILT_BY_ANOTHER_RELEASE,
            "packageDigest",
            "another release built the candidate than the one that applies it; build it with this release",
        ));
    }
    let candidate_fingerprint = &candidate.manifest().schema_fingerprint;
    match active {
        Some(active) => {
            registry_setting_reasons(active.governed_model(), candidate.governed_model(), reasons);
            system_grant_reasons(
                &active.migration_baseline().actions,
                candidate.registry().actions(),
                reasons,
            );
            // Within one compiler release the engine's own tables are the
            // same, so a different fingerprint comes from the listed changes,
            // each decided above. With no listed change, or across compiler
            // releases, it can only be the engine's own schema, or cannot be
            // told apart from it.
            let crosses_release = active.compiler_release() != candidate_release;
            if crosses_release {
                release_reasons(plan, candidate, active, reasons);
            }
            if active.schema_fingerprint() != candidate_fingerprint
                && (migration_plan.changes.is_empty() || crosses_release)
            {
                let next = if migration_plan.changes.is_empty() {
                    "no trial installation showed that it changes nothing else than this release names. If another reason asks to run the command again, do that first. Otherwise a person reviews this change"
                } else {
                    "apply a rebuild with no change first, which seals the package with this release, or have a person review this change"
                };
                reasons.push(UnattendedReason::new(
                    ENGINE_SCHEMA_CHANGE,
                    "schemaFingerprint",
                    format!(
                        "the candidate's schema fingerprint differs from the active package's in a way the listed changes do not explain, so apply may change tables the engine owns; {next}"
                    ),
                ));
            }
        }
        None => reasons.push(UnattendedReason::new(
            UNCLASSIFIED_CHANGE,
            "activePackageDigest",
            "the active package could not be compared with the candidate",
        )),
    }
    blocked_proposal_reasons(&plan.open_proposals, reasons);
    blocked_import_run_reason(&plan.open_import_runs, reasons);
    open_hook_answer_reason(&plan.open_hook_answers, reasons);
    if !plan.timer_previews.is_empty() {
        reasons.push(UnattendedReason::new(
            TIMER_CHANGE,
            "timerPreviews",
            "the package changes Record timers, which act on retained Records",
        ));
    }
    if !plan.statistical_release_impacts.is_empty() {
        reasons.push(UnattendedReason::new(
            STATISTICAL_RELEASE_HIDDEN,
            "statisticalReleaseImpacts",
            "the package changes a statistical dataset definition and starts a new release series; the earlier releases stay readable by definitionDigest until a publisher withdraws them",
        ));
    }
    // Nothing above needs a person, so every listed change is one this module
    // lets through. The answer is still "yes" only if the statements and the
    // model differences are exactly what such changes produce.
    if reasons.len() == found_before {
        for statement in &migration_plan.statements {
            if !recognised_unattended_statement(statement) {
                reasons.push(UnattendedReason::new(
                    UNRECOGNISED_STATEMENT,
                    "migration.generatedStatementCount",
                    format!(
                        "the package generates the statement `{}`, which is not one this release recognises as safe to run with no person present; it may scan, rewrite or lock a table",
                        statement.id
                    ),
                ));
            }
        }
        if let Some(active) = active {
            if !active.governs_the_same_model(candidate) {
                unexplained_model_reasons(
                    active.governed_model(),
                    candidate.governed_model(),
                    &migration_plan.changes,
                    reasons,
                );
            }
        }
    }
}

/// Registry-level settings the change set does not compare, decided here
/// whatever else the package changes. They are read from both governed
/// models, so the sealed migration baseline stays as it is.
fn registry_setting_reasons(
    active: &Value,
    candidate: &Value,
    reasons: &mut Vec<UnattendedReason>,
) {
    if active.get("reviewAuthorities") != candidate.get("reviewAuthorities") {
        reasons.push(UnattendedReason::new(
            ACCESS_OR_DISCLOSURE_CHANGE,
            "reviewAuthorities",
            "the package changes the registry's review authorities, which decide who may review a Proposal",
        ));
    }
    if active.get("timezone") != candidate.get("timezone") {
        reasons.push(UnattendedReason::new(
            TIMEZONE_CHANGED,
            "timezone",
            "the package changes the registry timezone, which moves the dates timers, actions, statistics and derived relations evaluate",
        ));
    }
}

/// What the files and the engine schema of two packages from different compiler
/// releases differ in.
struct ReleaseComparison {
    same_schema: bool,
    /// One reason for each file that differs.
    changed_files: Vec<UnattendedReason>,
    /// The step that may explain another schema. There is none to look for
    /// when nothing differs.
    step: Option<&'static ReleaseStep>,
}

impl ReleaseComparison {
    fn of(
        plan: &ActivationPlan,
        candidate: &VerifiedPackage,
        active: &VerifiedPredecessorPackage,
    ) -> Self {
        let mut compared = Self {
            same_schema: active.schema_fingerprint() == candidate.manifest().schema_fingerprint,
            changed_files: package_file_reasons(active.files(), &candidate.manifest().files),
            step: None,
        };
        if !compared.is_same() {
            compared.step = release_step(
                active.compiler_release(),
                plan.postgres_major,
                plan.role_mode,
            );
        }
        compared
    }

    /// The differences of the step that these packages show.
    fn differences(&self) -> Vec<ReleaseDifference> {
        match self.step {
            Some(step) if !self.same_schema => {
                step.tables.iter().map(ReleaseDifference::from).collect()
            }
            _ => Vec::new(),
        }
    }

    fn is_same(&self) -> bool {
        self.same_schema && self.changed_files.is_empty()
    }
}

/// The reasons that come from the files of a package another compiler release
/// sealed. Two packages with the same files and schema need no release step.
fn release_reasons(
    plan: &ActivationPlan,
    candidate: &VerifiedPackage,
    active: &VerifiedPredecessorPackage,
    reasons: &mut Vec<UnattendedReason>,
) {
    let compared = ReleaseComparison::of(plan, candidate, active);
    // The activation only takes over the same rules and the same tables, and
    // the trial installation shows whether the database agrees. What the new
    // release does otherwise comes with its programs, which start whether or
    // not this package is activated. A step that nobody rehearsed or a feature
    // without a request says nothing about the activation, so
    // `SuccessorChecks` only reports it.
    if compared.is_same() {
        return;
    }
    reasons.extend(compared.changed_files);
    if compared.step.is_none() {
        reasons.push(UnattendedReason::new(
            RELEASE_NOT_PROVEN,
            "activePackageDigest",
            format!(
                "the upgrade rehearsal of this release has no run from {} on PostgreSQL {} with the role mode `{}`; a person compares both packages first",
                active.compiler_release().map_or_else(
                    || "a release that the active package does not name".to_owned(),
                    |release| format!("v{release}"),
                ),
                plan.postgres_major,
                plan.role_mode,
            ),
        ));
        return;
    }
    let unproven = unproven_features(active);
    if !unproven.is_empty() {
        reasons.push(UnattendedReason::new(
            FEATURE_NOT_PROVEN,
            "activePackageDigest",
            format!(
                "the active package uses features that the upgrade rehearsal of this release has no request for: {}; a person compares what they do before and after. People chose the requests for the other features, and no program tests whether a request shows its feature. The rehearsal looks at each feature alone, not at two together. It never compares an accepted signed review completion or a mandate check that says yes, because both need your own runtime file",
                unproven.join(", ")
            ),
        ));
    }
}

/// The features of the active package that no request of the upgrade rehearsal
/// names.
fn unproven_features(active: &VerifiedPredecessorPackage) -> Vec<String> {
    features(&unproven_members(
        active.governed_model(),
        active.access_inventory(),
    ))
}

/// One reason for every packaged file two compiler releases do not write the
/// same, added and removed files included. A file whose role may differ is
/// left out.
fn package_file_reasons(
    active: &[PackageFile],
    candidate: &[PackageFile],
) -> Vec<UnattendedReason> {
    let mut reasons = Vec::new();
    let active = files_by_path(active);
    let candidate = files_by_path(candidate);
    let paths: BTreeSet<&str> = active.keys().chain(candidate.keys()).copied().collect();
    for path in paths {
        let (before, after) = (active.get(path), candidate.get(path));
        let verb = match (before, after) {
            (Some(before), Some(after)) if before == after => continue,
            (Some(_), Some(_)) => "changes",
            (None, _) => "adds",
            (_, None) => "removes",
        };
        if [before, after]
            .into_iter()
            .flatten()
            .all(|file| may_differ_across_releases(file.role))
        {
            continue;
        }
        reasons.push(UnattendedReason::new(
            PACKAGE_FILE_CHANGED,
            "packageDigest",
            format!(
                "another compiler release sealed the active package, and the candidate {verb} `{path}`; a person compares that file in both packages first"
            ),
        ));
    }
    reasons
}

fn files_by_path(files: &[PackageFile]) -> BTreeMap<&str, &PackageFile> {
    files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect()
}

/// Whether a packaged file of this role may differ between two compiler
/// releases without a person. The list is closed, and a new role has to be
/// decided here.
fn may_differ_across_releases(role: PackageFileRole) -> bool {
    use PackageFileRole as Role;
    match role {
        // The migration plan names the package it migrates from, so it
        // differs in every successor, and every condition of this module
        // reads what it holds.
        Role::MigrationPlan => true,
        // The reviewed files belong to one activation. A candidate that
        // carries any needs a person already, and a candidate without them
        // leaves behind only what the active package ran.
        Role::ReviewedMigrationDescriptor
        | Role::ReviewedMigrationStepSql
        | Role::ReviewedMigrationAssertionSql
        | Role::MigrationRehearsalReceipt
        | Role::MigrationRehearsalFixture => true,
        Role::SourceProject
        | Role::SourceProjectPlannerScript
        | Role::SourceProjectEvidenceContract
        | Role::SourceModule
        | Role::SourceModuleAsset
        | Role::SourceModulePlannerScript
        | Role::FixtureJourneys
        | Role::GovernedModel
        | Role::PhysicalNameInventory
        | Role::RouteInventory
        | Role::AccessInventory
        | Role::QueryInventory
        | Role::EventInventory
        | Role::ActionInventory
        | Role::CallerSafeMetadata
        | Role::GeneratedDdl
        | Role::GeneratedOpenapi
        | Role::EntityJsonSchema
        | Role::ActionJsonSchema
        | Role::ReviewContextSchemaIndex
        | Role::ReviewContextJsonSchema
        | Role::LossyManifestProjection
        | Role::DcatCatalogProjection => false,
    }
}

/// A submitted Proposal of an Action that applies automatically froze the
/// revision of the system apply grant beside the Action's own. When only the
/// grant's revision moves, the plan's counts do not show it, and the
/// automatic executor refuses the frozen one of a Proposal submitted under the
/// Action's current revision. Activation carries a Proposal submitted under an
/// earlier revision to the candidate's grant, so that one goes on.
fn system_grant_reasons(
    active: &CompiledActionInventory,
    candidate: &CompiledActionInventory,
    reasons: &mut Vec<UnattendedReason>,
) {
    for action in &candidate.actions {
        let Some(before) = active.actions.iter().find(|before| before.id == action.id) else {
            continue;
        };
        if before.definition_revision == action.definition_revision
            && system_grant_revision(&before.execution) != system_grant_revision(&action.execution)
        {
            reasons.push(UnattendedReason::new(
                SYSTEM_GRANT_CHANGED,
                "openProposals",
                format!(
                    "the package changes only the system apply grant of the Action `{}`, and the Proposals submitted under its current revision froze the earlier grant, so they would not apply automatically after this activation; before apply, a person runs `bregctl proposal-retention list` with the bregctl of the release that serves now and has each Proposal submitted under that revision applied or cancelled",
                    action.id
                ),
            ));
        }
    }
}

fn system_grant_revision(execution: &CompiledActionExecution) -> Option<&str> {
    match execution {
        CompiledActionExecution::Proposal { proposal } => proposal
            .system_apply_grant
            .as_ref()
            .map(|grant| grant.revision.as_str()),
        CompiledActionExecution::Immediate => None,
    }
}

/// Apply blocks the submitted Proposals the plan counts as blocked and
/// withdraws their Reviews, so a person checks first. A Proposal the package's
/// own migration may block counts too. The counts are the plan's live ones: a
/// Proposal submitted after the plan is not in them, and neither is one
/// activation blocks because its target record was edited.
fn blocked_proposal_reasons(impacts: &[OpenProposalImpact], reasons: &mut Vec<UnattendedReason>) {
    for impact in impacts {
        let (up_to, blocked) = match (impact.blocked, impact.may_be_blocked) {
            (0, 0) => continue,
            (blocked, 0) => ("", blocked),
            (blocked, may_be_blocked) => ("up to ", blocked + may_be_blocked),
        };
        reasons.push(UnattendedReason::new(
            FROZEN_PROPOSALS_AFFECTED,
            "openProposals",
            format!(
                "apply would block {up_to}{blocked} open submitted Proposal(s) of the Action `{}` and withdraw their Reviews; a person checks them first",
                impact.action_id
            ),
        ));
    }
}

/// Apply blocks the open import runs whose rules the package changes. A
/// blocked run cannot continue, so a person decides what becomes of the rest
/// of its file.
fn blocked_import_run_reason(runs: &OpenImportRunImpact, reasons: &mut Vec<UnattendedReason>) {
    if runs.blocked > 0 {
        reasons.push(UnattendedReason::new(
            OPEN_IMPORT_RUNS_AFFECTED,
            "openImportRuns",
            format!(
                "apply would block {} open import run(s), because the package changes a rule of their Record type or access profile; a person checks them first",
                runs.blocked
            ),
        ));
    }
}

/// Every activation refuses the answer to an event from before it, whatever the
/// package changes. An event that is pending or leased ends by itself while the
/// registry serves. A dead letter does not, so it is no reason.
fn open_hook_answer_reason(answers: &[OpenHookAnswers], reasons: &mut Vec<UnattendedReason>) {
    let unfinished = unfinished_hook_answers(answers);
    if unfinished == 0 {
        return;
    }
    let hooks = answers
        .iter()
        .filter(|hook| hook.unfinished > 0)
        .map(|hook| hook.compiled_delivery_id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let dead_lettered: u64 = answers.iter().map(|hook| hook.dead_lettered).sum();
    let dead_letters = if dead_lettered == 0 {
        String::new()
    } else {
        format!(
            ". The {dead_lettered} dead letter(s) of such hooks do not end by waiting: replay the ones that matter before the activation, and leave the others"
        )
    };
    reasons.push(UnattendedReason::new(
        OPEN_HOOK_ANSWERS_REFUSED,
        "openHookAnswers",
        format!(
            "{unfinished} event(s) of `url` hooks that can answer with a change are pending or leased: {hooks}. An answer that arrives after the activation is refused, and somebody must then make that change again. While `breg` serves, wait until `bregctl hook list` shows no pending or leased event of these hooks, then run the same command again. If `breg` is already stopped, waiting does not help: start the release that served before again, let the events end, and run the same command again, or a person decides to apply without the answers{dead_letters}"
        ),
    ));
}

/// A generated statement whose shape is known not to scan, rewrite or hold a
/// table for long: a plain added column with no check, default, generation
/// or requiredness, a replaced source or derived view, or a dropped Record
/// type policy that activation reinstalls from the candidate's catalog.
fn recognised_unattended_statement(statement: &DdlStatement) -> bool {
    let sql = statement.sql.as_str();
    match statement.kind {
        DdlStatementKind::Column => plain_added_column(sql),
        DdlStatementKind::View => {
            sql.starts_with("CREATE OR REPLACE VIEW registry_source.")
                || sql.starts_with("CREATE OR REPLACE VIEW registry_derived.")
        }
        // Action and Proposal policy names hash ids, but their bodies
        // embed the Action's definition revision. A field on a Record type
        // an Action writes changes that revision and so the body: the
        // successor drops the policy under its unchanged name, and
        // activation reinstalls it from the candidate's catalog and verifies
        // it. No other policy, a disclosure policy included, is dropped
        // unattended.
        DdlStatementKind::Policy => {
            [
                "registry_action_rls_",
                "registry_action_link_rls_",
                "registry_proposal_",
            ]
            .iter()
            .any(|prefix| sql.starts_with(&format!("DROP POLICY IF EXISTS \"{prefix}")))
                && sql.contains(" ON registry_data.")
                && !sql.contains("CASCADE")
        }
        DdlStatementKind::Schema
        | DdlStatementKind::Table
        | DdlStatementKind::Function
        | DdlStatementKind::Reference
        | DdlStatementKind::Constraint
        | DdlStatementKind::Index
        | DdlStatementKind::RowSecurity
        | DdlStatementKind::Grant
        | DdlStatementKind::Trigger => false,
    }
}

/// `ALTER TABLE registry_data."t" ADD COLUMN "c" <type>`, optionally with the
/// generated text collation, and nothing else.
fn plain_added_column(sql: &str) -> bool {
    fn quoted(rest: &str) -> Option<&str> {
        let rest = rest.strip_prefix('"')?;
        let end = rest.find('"')?;
        let (name, rest) = rest.split_at(end);
        let rest = &rest[1..];
        (!name.is_empty() && !rest.starts_with('"')).then_some(rest)
    }
    let column = sql
        .strip_prefix("ALTER TABLE registry_data.")
        .and_then(quoted)
        .and_then(|rest| rest.strip_prefix(" ADD COLUMN "))
        .and_then(quoted)
        .and_then(|rest| rest.strip_prefix(' '));
    let Some(column) = column else {
        return false;
    };
    let column_type = column
        .strip_suffix(" COLLATE pg_catalog.pg_c_utf8")
        .unwrap_or(column);
    let bounded = |name: &str, arity: usize| {
        column_type
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('('))
            .and_then(|rest| rest.strip_suffix(')'))
            .is_some_and(|arguments| {
                let arguments: Vec<&str> = arguments.split(',').collect();
                arguments.len() == arity
                    && arguments.iter().all(|argument| {
                        !argument.is_empty() && argument.bytes().all(|byte| byte.is_ascii_digit())
                    })
            })
    };
    matches!(
        column_type,
        "boolean" | "text" | "bigint" | "date" | "timestamptz" | "uuid" | "jsonb" | "bytea"
    ) || bounded("varchar", 1)
        || bounded("numeric", 2)
}

/// Compare both governed models once the differences the listed unattended
/// changes make are taken out: an added optional field leaves its entry, its
/// stored field and its physical name, a widened encrypted field its new
/// type, and every content digest moves with them. Whatever still differs no
/// listed change accounts for.
fn unexplained_model_reasons(
    active: &Value,
    candidate: &Value,
    changes: &[CompiledRegistryChange],
    reasons: &mut Vec<UnattendedReason>,
) {
    let mut active = active.clone();
    let mut candidate = candidate.clone();
    for change in changes {
        let (Some(record_type), Some(field)) = (
            change.target.record_type_id.as_deref(),
            change.target.member_id.as_deref(),
        ) else {
            continue;
        };
        match change.code {
            CompiledRegistryChangeCode::FieldAddedOptional => {
                remove_added_field(&mut candidate, record_type, field);
            }
            CompiledRegistryChangeCode::FieldVocabularyCodesAdded
            | CompiledRegistryChangeCode::FieldLengthWidened => {
                restore_field(&active, &mut candidate, record_type, field);
            }
            _ => {}
        }
    }
    strip_content_digests(&mut active);
    strip_content_digests(&mut candidate);
    let (Some(active), Some(candidate)) = (active.as_object(), candidate.as_object()) else {
        reasons.push(UnattendedReason::new(
            UNCLASSIFIED_CHANGE,
            "activePackageDigest",
            "the active package's governed model could not be compared with the candidate's",
        ));
        return;
    };
    let members: BTreeSet<&String> = active.keys().chain(candidate.keys()).collect();
    for member in members {
        if active.get(member) != candidate.get(member) {
            reasons.push(UnattendedReason::new(
                UNCLASSIFIED_CHANGE,
                "migration.changeCounts",
                format!(
                    "the candidate's governed model changes `{member}` in a way no listed change accounts for"
                ),
            ));
        }
    }
}

/// Removes an added optional field from the comparison, but only a plain one.
/// A field that generates its value, plays a valid-time role, references
/// another Record type, carries a pattern, a conditional rule or a lookup
/// stays in, so the model difference is named instead of excused.
fn remove_added_field(model: &mut Value, record_type: &str, field: &str) {
    let entry = format!(
        "/recordTypes/{}/fields/{}",
        pointer_token(record_type),
        pointer_token(field)
    );
    let plain = model.pointer(&entry).is_some_and(|entry| {
        [
            "generate",
            "validTimeRole",
            "relationship",
            "pattern",
            "requiredWhen",
            "allowedWhen",
        ]
        .iter()
        .all(|member| entry.get(member).is_none_or(Value::is_null))
            && entry
                .pointer("/encryption/blindIndex")
                .is_none_or(Value::is_null)
    });
    if !plain {
        return;
    }
    if let Some(entity) = model
        .get_mut("recordTypes")
        .and_then(|types| types.get_mut(record_type))
    {
        if let Some(fields) = entity.get_mut("fields").and_then(Value::as_object_mut) {
            fields.remove(field);
        }
        if let Some(stored) = entity.get_mut("storedFields").and_then(Value::as_array_mut) {
            stored.retain(|stored| stored.get("id").and_then(Value::as_str) != Some(field));
        }
        if let Some(stored) = entity
            .pointer_mut("/sourceRelation/storedFields")
            .and_then(Value::as_array_mut)
        {
            stored.retain(|stored| stored.as_str() != Some(field));
        }
    }
    if let Some(names) = model
        .pointer_mut(&format!(
            "/physicalNames/entities/{}/fields",
            pointer_token(record_type)
        ))
        .and_then(Value::as_object_mut)
    {
        names.remove(field);
    }
}

/// Restores only the type of a widened field, in its field entry and its
/// stored field, so any other edit to that field stays in the comparison.
fn restore_field(active: &Value, candidate: &mut Value, record_type: &str, field: &str) {
    let entity = format!("/recordTypes/{}", pointer_token(record_type));
    let field_type = format!("{entity}/fields/{}/fieldType", pointer_token(field));
    if let (Some(before), Some(after)) = (
        active.pointer(&field_type).cloned(),
        candidate.pointer_mut(&field_type),
    ) {
        *after = before;
    }
    let stored_type = |model: &Value| {
        model
            .pointer(&format!("{entity}/storedFields"))
            .and_then(Value::as_array)
            .and_then(|stored| {
                stored
                    .iter()
                    .position(|stored| stored.get("id").and_then(Value::as_str) == Some(field))
            })
            .map(|index| format!("{entity}/storedFields/{index}/fieldType"))
    };
    if let (Some(before), Some(pointer)) = (
        stored_type(active).and_then(|pointer| active.pointer(&pointer).cloned()),
        stored_type(candidate),
    ) {
        if let Some(after) = candidate.pointer_mut(&pointer) {
            *after = before;
        }
    }
}

/// Content digests are derived from the definitions they name, so they move
/// with any accounted difference and prove nothing on their own: a
/// definition's `definitionRevision`, and the action and grant revisions a
/// Proposal's system apply grant pins. [`system_grant_reasons`] decides a
/// grant revision that moves without its Action's.
fn strip_content_digests(value: &mut Value) {
    match value {
        Value::Object(members) => {
            members.remove("definitionRevision");
            if let Some(grant) = members
                .get_mut("systemApplyGrant")
                .and_then(Value::as_object_mut)
            {
                grant.remove("actionRevision");
                grant.remove("revision");
            }
            members.values_mut().for_each(strip_content_digests);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_content_digests),
        _ => {}
    }
}

fn pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// The reason one compiler change needs a person, or `None` when it applies
/// unattended. A compiler-additive change applies unattended only when it is
/// listed here by code; every code has to be decided.
fn change_reason(
    candidate: &VerifiedPackage,
    change: &CompiledRegistryChange,
) -> Option<UnattendedReason> {
    use CompiledRegistryChangeClass as Class;
    use CompiledRegistryChangeCode as Code;

    let code = change_code(change);
    let by_class = |condition, path, consequence: &str| {
        Some(UnattendedReason::new(
            condition,
            path,
            format!("the package makes a `{code}` change, {consequence}"),
        ))
    };
    match change.class {
        Class::AccessOrDisclosureChange => {
            return by_class(
                ACCESS_OR_DISCLOSURE_CHANGE,
                "migration.changeCounts.accessOrDisclosureChange",
                "which changes who may read, write or receive data",
            );
        }
        Class::DataBackfillRequired => {
            return by_class(
                DATA_BACKFILL_REQUIRED,
                "migration.changeCounts.dataBackfillRequired",
                "which needs existing Records filled in",
            );
        }
        Class::DestructiveOrIrreversible => {
            return by_class(
                DESTRUCTIVE_OR_IRREVERSIBLE,
                "migration.changeCounts.destructiveOrIrreversible",
                "which removes or rewrites retained data",
            );
        }
        Class::Unsupported => {
            return by_class(
                UNSUPPORTED_CHANGE,
                "migration.changeCounts.unsupported",
                "which this release does not apply in place",
            );
        }
        Class::CompatibleAdditive => {}
    }
    let additive = "migration.changeCounts.compatibleAdditive";
    match change.code {
        // Derived SQL may read any column its reader's row security admits,
        // so new SQL, behind a new or an unchanged field, can disclose other
        // data, and its cardinality decides whether reads still succeed.
        Code::DerivedRelationAdded => Some(UnattendedReason::new(
            DERIVED_SQL_CHANGED,
            additive,
            "the package adds a derived relation, whose SQL decides what its derived fields disclose",
        )),
        Code::DerivedRelationChanged => Some(UnattendedReason::new(
            DERIVED_SQL_CHANGED,
            additive,
            "the package changes the SQL of a derived relation, which decides what its derived fields disclose",
        )),
        Code::FieldAddedOptional
        | Code::FieldVocabularyCodesAdded
        | Code::FieldLengthWidened
        | Code::FieldRequiredWhenAdded
        | Code::FieldRequiredWhenChanged
        | Code::FieldAllowedWhenAdded
        | Code::FieldAllowedWhenChanged
        | Code::ConstraintAdded
        | Code::IndexAdded => locks_or_rewrites_a_table(candidate.registry(), change).then(|| {
            UnattendedReason::new(
                LOCK_OR_REWRITE_RISK,
                additive,
                format!(
                    "the package makes a `{code}` change, which locks a table against writes while it checks or rewrites every row"
                ),
            )
        }),
        // A new Record type brings its own access profiles, which are not
        // listed as separate changes, so it counts as an access change.
        Code::EntityAdded => Some(UnattendedReason::new(
            RECORD_TYPE_ADDED,
            additive,
            "the package adds a Record type, which brings who may read and write it",
        )),
        Code::RecordTimerStoreAdded => Some(UnattendedReason::new(
            ENGINE_SCHEMA_CHANGE,
            additive,
            "the package installs the engine's Record timer store",
        )),
        Code::RegistryIdentityChanged
        | Code::RegistryVersionChanged
        | Code::EntityRemoved
        | Code::EntityPhysicalNameChanged
        | Code::EntityRouteChanged
        | Code::EntityMutationModeChanged
        | Code::EntityClassificationChanged
        | Code::EntityAccessRequirementsChanged
        | Code::EntityAccessLogChanged
        | Code::EntityGeoJsonChanged
        | Code::EntityTemporalChanged
        | Code::EntityDatasetChanged
        | Code::EntityBatchChanged
        | Code::EntityMembershipChanged
        | Code::EntityHierarchyAdded
        | Code::EntityHierarchyChanged
        | Code::EntityHierarchyRemoved
        | Code::EntityConsentRequirementsChanged
        | Code::EntityLookupsChanged
        | Code::EntityReadPathsChanged
        | Code::EntityChangeControlChanged
        | Code::EntityDisclosureConditionsChanged
        | Code::FieldApiNameChanged
        | Code::DerivedFieldChanged
        | Code::RecordAttachmentSlotAdded
        | Code::RecordAttachmentSlotRemoved
        | Code::RecordAttachmentSlotChanged
        | Code::FieldAddedRequired
        | Code::FieldRemoved
        | Code::FieldTypeChanged
        | Code::FieldPhysicalNameChanged
        | Code::FieldRequirednessChanged
        | Code::FieldGenerationChanged
        | Code::FieldPatternAdded
        | Code::FieldPatternChanged
        | Code::FieldPatternRemoved
        | Code::FieldRequiredWhenRemoved
        | Code::FieldAllowedWhenRemoved
        | Code::FieldEncryptionChanged
        | Code::FieldLookupChanged
        | Code::FieldClassificationChanged
        | Code::FieldTemporalRoleChanged
        | Code::DerivedRelationRemoved
        | Code::ReferenceTargetChanged
        | Code::ConstraintRemoved
        | Code::ConstraintChanged
        | Code::IndexRemoved
        | Code::IndexChanged
        | Code::AccessProfileAdded
        | Code::AccessProfileRemoved
        | Code::AccessProfileChanged
        | Code::RouteAdded
        | Code::RouteRemoved
        | Code::RouteChanged
        | Code::QueryInventoryChanged
        | Code::EventAdded
        | Code::EventRemoved
        | Code::EventChanged
        | Code::TimerAdded
        | Code::TimerRemoved
        | Code::TimerChanged
        | Code::ActionAdded
        | Code::ActionRemoved
        | Code::ActionChanged
        | Code::ConsentRecordChanged
        | Code::RecipientOrganizationAdded
        | Code::RecipientOrganizationRemoved
        | Code::RecipientOrganizationChanged
        | Code::RecipientGroupAdded
        | Code::RecipientGroupRemoved
        | Code::RecipientGroupChanged
        | Code::StatisticalDatasetAdded
        | Code::StatisticalDatasetRemoved
        | Code::StatisticalDatasetChanged
        | Code::ExternalViewsChanged => Some(UnattendedReason::new(
            UNCLASSIFIED_CHANGE,
            additive,
            format!(
                "the package makes a `{code}` change that is not decided as safe to apply unattended"
            ),
        )),
    }
}

/// The change code as the package and `bregctl diff` spell it.
fn change_code(change: &CompiledRegistryChange) -> String {
    serde_json::to_value(change.code)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{:?}", change.code))
}

#[cfg(test)]
#[path = "unattended/tests.rs"]
mod tests;
