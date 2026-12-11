// SPDX-License-Identifier: Apache-2.0
//! Whether a planned activation applies with no person present.
//!
//! Threat: a deploy job that applies every pending plan applies an access or
//! disclosure change, a table lock during working hours, or an engine schema
//! change nobody read. Enforcement: the answer is derived only from the
//! verified candidate, the verified active package and the plan the database
//! checks produced, never from a caller's flag. It is "yes" only when no
//! reason is found, and every compiler change code has to be decided here
//! before it can answer "yes".

use serde::Serialize;

use crate::migration::{ActivationPlan, PlannedActivation};
use crate::package::{
    CompiledRegistryChange, CompiledRegistryChangeClass, CompiledRegistryChangeCode,
    VerifiedPackage, VerifiedPredecessorPackage,
};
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
        PlannedActivation::RoleChange => reasons.push(UnattendedReason::new(
            ROLE_MODE_CHANGE,
            "activation",
            "apply would activate the active package again to change its database roles or restore its runtime grants",
        )),
        PlannedActivation::AlreadyActive => {
            if let Some(finding) = plan.active_catalog_finding {
                reasons.push(UnattendedReason::new(
                    PACKAGE_NOT_SERVABLE,
                    "activePackageDigest",
                    format!(
                        "the database catalog differs from what this release expects for the active package ({finding}), so this release would not serve it; run `bregctl doctor` to name the objects"
                    ),
                ));
            }
        }
        PlannedActivation::Successor => {
            successor_reasons(plan, candidate, active, &mut reasons);
        }
    }
    reasons.sort();
    reasons.dedup();
    reasons
}

fn successor_reasons(
    plan: &ActivationPlan,
    candidate: &VerifiedPackage,
    active: Option<&VerifiedPredecessorPackage>,
    reasons: &mut Vec<UnattendedReason>,
) {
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
    let candidate_fingerprint = &candidate.manifest().schema_fingerprint;
    match active {
        Some(active) => {
            // The listed changes compare what the migration baseline holds.
            // A model difference they do not name, such as a label edit or a
            // registry-level setting outside the baseline, is not decided.
            if migration_plan.changes.is_empty() && !active.governs_the_same_model(candidate) {
                reasons.push(UnattendedReason::new(
                    UNCLASSIFIED_CHANGE,
                    "migration.changeCounts",
                    "the candidate's model differs from the active package's in a way no listed change names",
                ));
            }
            // Within one compiler release the engine's own tables are the
            // same, so a different fingerprint comes from the listed changes,
            // each decided above. With no listed change, or across compiler
            // releases, it can only be the engine's own schema, or cannot be
            // told apart from it.
            let crosses_release =
                active.compiler_release() != candidate.manifest().compiler.release.as_deref();
            if active.schema_fingerprint() != candidate_fingerprint
                && (migration_plan.changes.is_empty() || crosses_release)
            {
                reasons.push(UnattendedReason::new(
                    ENGINE_SCHEMA_CHANGE,
                    "schemaFingerprint",
                    "the candidate's schema fingerprint differs from the active package's in a way the listed changes do not explain, so apply may change tables the engine owns; apply a rebuild with no change first, which seals the package with this release, or have a person review this change",
                ));
            }
        }
        None => reasons.push(UnattendedReason::new(
            UNCLASSIFIED_CHANGE,
            "activePackageDigest",
            "the active package could not be compared with the candidate",
        )),
    }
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
            "the package changes a statistical dataset definition and hides its retained releases",
        ));
    }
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
        Code::DerivedRelationAdded => None,
        // Derived SQL may read any column its reader's row security admits,
        // so new SQL behind an unchanged field can disclose other data.
        Code::DerivedRelationChanged => Some(UnattendedReason::new(
            DERIVED_SQL_CHANGED,
            additive,
            "the package changes the SQL of a derived relation, which decides what its derived fields disclose",
        )),
        Code::FieldAddedOptional
        | Code::FieldVocabularyCodesAdded
        | Code::FieldLengthWidened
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
        | Code::EntityConsentRequirementsChanged
        | Code::EntityLookupsChanged
        | Code::EntityReadPathsChanged
        | Code::EntityChangeControlChanged
        | Code::EntityDisclosureConditionsChanged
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
