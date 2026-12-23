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

use serde::Serialize;
use serde_json::Value;

use crate::generated_ddl::{DdlStatement, DdlStatementKind};
use crate::migration::{ActivationPlan, PlannedActivation};
use crate::open_work_report::{OpenImportRunImpact, OpenProposalImpact};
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
const TIMEZONE_CHANGED: &str = "breg.unattended.timezone-changed";
const FROZEN_PROPOSALS_AFFECTED: &str = "breg.unattended.frozen-proposals-affected";
const OPEN_IMPORT_RUNS_AFFECTED: &str = "breg.unattended.open-import-runs-affected";
const UNRECOGNISED_STATEMENT: &str = "breg.unattended.unrecognised-statement";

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
                        "the database is not in the state this release serves the active package from ({finding}); run `bregctl doctor` to name the cause"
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
    let candidate_fingerprint = &candidate.manifest().schema_fingerprint;
    match active {
        Some(active) => {
            registry_setting_reasons(active.governed_model(), candidate.governed_model(), reasons);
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
    blocked_proposal_reasons(&plan.open_proposals, reasons);
    blocked_import_run_reason(&plan.open_import_runs, reasons);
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
    let members: std::collections::BTreeSet<&String> =
        active.keys().chain(candidate.keys()).collect();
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
/// Proposal's system apply grant pins.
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
