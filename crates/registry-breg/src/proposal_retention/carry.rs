// SPDX-License-Identifier: Apache-2.0
//! Which open submitted Proposals a successor activation carries.
//!
//! One classification decides for `check`, `plan`, activation and the Apply
//! backstop. It compares each Proposal Action of the verified predecessor
//! archive with the candidate's and gives either a block for every open
//! submission on the Action, or the per-submission checks a carried
//! submission must still pass: its frozen review authority is declared, no
//! Record type its frozen effects write changed shape, and its frozen
//! effects, guard reads and input targets fall inside what the candidate's
//! Action may write or read. The per-submission checks run as one SQL
//! predicate over the stored submissions, so activation and the activation
//! guard evaluate them the same way.
//!
//! A draft is saved input. It is never blocked here and never pinned to a
//! revision: activation moves it to the candidate's revision.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::contract::Operation;
use crate::model::{
    CompiledAction, CompiledActionExecution, CompiledEntity, CompiledProposalApplication,
    CompiledProposalReview, CompiledRegistry,
};
use crate::package::{CompiledRegistryChangeCode, CompiledRegistryMigrationBaseline};

/// What a reviewed migration states for the open submitted work on one
/// Action whose change needs a statement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OpenWorkStatement {
    /// Open submissions keep standing under the new package.
    Continue,
    /// Open submissions are blocked and the requester submits again: those
    /// frozen under one of `revisions`, or every one when absent.
    Resubmit { revisions: Option<BTreeSet<String>> },
}

/// The statement for each Action, by Action id.
pub type OpenWorkStatements = BTreeMap<String, OpenWorkStatement>;

/// Why an activation blocked a submitted Proposal. Stored beside
/// `blocked_reason`, which stays `package-changed` for every activation
/// block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockDetail {
    /// No verified predecessor archive was supplied, so every Action counts
    /// as changed.
    PredecessorUnverified,
    ActionRemoved,
    NotProposalMode,
    /// The Action moved between manual and automatic application.
    ApplicationModeChanged,
    /// A change needs an `openWork` statement and the migration gives none.
    StatementMissing,
    StatementResubmit,
    /// The submission did not stand under the replaced activation: it is
    /// frozen under neither the archived revision nor a carry row.
    NotCarriedForward,
    ReviewAuthorityAbsent,
    ShapeChanged,
    OutsideCeiling,
}

impl BlockDetail {
    pub const ALL: [Self; 10] = [
        Self::PredecessorUnverified,
        Self::ActionRemoved,
        Self::NotProposalMode,
        Self::ApplicationModeChanged,
        Self::StatementMissing,
        Self::StatementResubmit,
        Self::NotCarriedForward,
        Self::ReviewAuthorityAbsent,
        Self::ShapeChanged,
        Self::OutsideCeiling,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Self::PredecessorUnverified => "predecessor-unverified",
            Self::ActionRemoved => "action-removed",
            Self::NotProposalMode => "not-proposal-mode",
            Self::ApplicationModeChanged => "application-mode-changed",
            Self::StatementMissing => "statement-missing",
            Self::StatementResubmit => "statement-resubmit",
            Self::NotCarriedForward => "not-carried-forward",
            Self::ReviewAuthorityAbsent => "review-authority-absent",
            Self::ShapeChanged => "shape-changed",
            Self::OutsideCeiling => "outside-ceiling",
        }
    }
}

/// One class of change between two compiled forms of a Proposal Action.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ActionChange {
    /// Effects, Function, target uses, bounds, plan evidence and request
    /// files: frozen effects never rerun the planner.
    Plan,
    Inputs,
    Messages,
    Display,
    /// Grants, retention, hooks, submit guards, review context and
    /// attachment slots, which are always read from the current package.
    CurrentPackage,
    CommitGuards,
    CommitEvidence,
    Review,
    ApplicationPolicy,
    /// Manual and automatic application swap.
    ApplicationMode,
    /// A member the table does not name.
    Unlisted,
}

impl ActionChange {
    /// The class of one member of the compiled Action, by its serialized
    /// path. A member the table does not name is unlisted and needs a
    /// statement, so a new member fails safe.
    fn of(path: &str) -> Self {
        match path {
            "effects"
            | "handler"
            | "resultEffects"
            | "targetUses"
            | "maximumTargets"
            | "maximumFieldMutations"
            | "maximumSnapshotBytes"
            | "evidence"
            | "attachments" => Self::Plan,
            "inputs" | "execution.proposal.additionalForms" => Self::Inputs,
            "execution.proposal.messages" => Self::Messages,
            "display" | "grouping" => Self::Display,
            "permissions"
            | "execution.proposal.permissions"
            | "execution.proposal.retention"
            | "execution.proposal.hooks"
            | "execution.proposal.submitGuards"
            | "execution.proposal.reviewContext"
            | "execution.proposal.attachments" => Self::CurrentPackage,
            "requires" => Self::CommitGuards,
            "commitEvidence" => Self::CommitEvidence,
            "execution.proposal.review" => Self::Review,
            "execution.proposal.application" | "execution.proposal.systemApplyGrant" => {
                Self::ApplicationPolicy
            }
            _ => Self::Unlisted,
        }
    }

    fn needs_statement(self) -> bool {
        match self {
            Self::Plan | Self::Inputs | Self::Messages | Self::Display | Self::CurrentPackage => {
                false
            }
            Self::CommitGuards
            | Self::CommitEvidence
            | Self::Review
            | Self::ApplicationPolicy
            | Self::Unlisted => true,
            // Decided before statements: it always blocks.
            Self::ApplicationMode => false,
        }
    }
}

/// Whether a change code changes the shape of the Record type it names. The
/// match is total over the change codes, so a new code does not compile
/// until someone decides whether it is a shape change.
fn changes_record_shape(code: CompiledRegistryChangeCode) -> bool {
    use CompiledRegistryChangeCode as Code;
    match code {
        Code::EntityRemoved
        | Code::EntityPhysicalNameChanged
        | Code::EntityMutationModeChanged
        | Code::EntityClassificationChanged
        | Code::EntityGeoJsonChanged
        | Code::EntityTemporalChanged
        | Code::EntityChangeControlChanged
        | Code::FieldAddedOptional
        | Code::FieldAddedRequired
        | Code::FieldRemoved
        | Code::FieldTypeChanged
        | Code::FieldVocabularyCodesAdded
        | Code::FieldLengthWidened
        | Code::FieldPhysicalNameChanged
        | Code::FieldRequirednessChanged
        | Code::FieldGenerationChanged
        | Code::FieldPatternAdded
        | Code::FieldPatternChanged
        | Code::FieldPatternRemoved
        | Code::FieldEncryptionChanged
        | Code::FieldClassificationChanged
        | Code::FieldTemporalRoleChanged
        | Code::ReferenceTargetChanged
        | Code::ConstraintAdded
        | Code::ConstraintRemoved
        | Code::ConstraintChanged => true,
        Code::RegistryIdentityChanged
        | Code::RegistryVersionChanged
        | Code::RecordTimerStoreAdded
        | Code::EntityAdded
        | Code::EntityRouteChanged
        | Code::EntityAccessRequirementsChanged
        | Code::EntityAccessLogChanged
        | Code::EntityDatasetChanged
        | Code::EntityBatchChanged
        | Code::EntityMembershipChanged
        | Code::EntityConsentRequirementsChanged
        | Code::EntityLookupsChanged
        | Code::EntityReadPathsChanged
        | Code::EntityDisclosureConditionsChanged
        | Code::FieldApiNameChanged
        | Code::DerivedFieldChanged
        | Code::RecordAttachmentSlotAdded
        | Code::RecordAttachmentSlotRemoved
        | Code::RecordAttachmentSlotChanged
        | Code::FieldLookupChanged
        | Code::DerivedRelationAdded
        | Code::DerivedRelationRemoved
        | Code::DerivedRelationChanged
        | Code::IndexAdded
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
        | Code::ExternalViewsChanged => false,
    }
}

/// What activation does with the open submissions of one candidate
/// Proposal Action.
#[derive(Clone, Debug)]
pub(crate) enum ActionCarry {
    /// Every open submission not frozen under the candidate's revision
    /// blocks.
    BlockAll(BlockDetail),
    /// Open submissions carry when they pass these checks.
    Carry(SubmissionChecks),
}

/// The per-submission checks of a carried Action, as SQL parameters.
#[derive(Clone, Debug)]
pub(crate) struct SubmissionChecks {
    /// The revision the archive stored for the Action.
    pub archived_revision: String,
    /// Frozen revisions the reviewed migration asks to resubmit.
    pub resubmit_revisions: Option<Vec<String>>,
    /// Record types whose shape differs from the predecessor baseline.
    pub changed_shapes: Vec<String>,
    /// `{"write":{type:{operation:[field]}},"read":{type:true|[field]}}`:
    /// what the candidate's Action may write and read. `true` reads any
    /// field of the type.
    pub ceiling: Value,
    /// The review authorities the candidate declares.
    pub authorities: Vec<String>,
}

/// What one activation compares every Proposal Action against: the
/// verified predecessor archive and what the package change does to Record
/// shapes, computed once.
pub(crate) struct ActivationCarry<'a> {
    candidate: &'a CompiledRegistry,
    predecessor: Option<&'a CompiledRegistryMigrationBaseline>,
    changed_shapes: Vec<String>,
    authorities: Vec<String>,
}

impl<'a> ActivationCarry<'a> {
    /// `predecessor` must come from the verified active package archive,
    /// never from the candidate's own copy of it, which the candidate's
    /// author controls.
    pub(crate) fn new(
        candidate: &'a CompiledRegistry,
        predecessor: Option<&'a CompiledRegistryMigrationBaseline>,
    ) -> Self {
        let changed_shapes = predecessor
            .map(|predecessor| {
                crate::package::compiled_registry_change_set_from_baseline(
                    predecessor,
                    candidate,
                    &predecessor.package_digest,
                )
                .changes
                .into_iter()
                .filter(|change| changes_record_shape(change.code))
                .filter_map(|change| change.target.record_type_id)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
            })
            .unwrap_or_default();
        Self {
            candidate,
            predecessor,
            changed_shapes,
            authorities: candidate
                .review_authorities()
                .iter()
                .map(|authority| authority.id.clone())
                .collect(),
        }
    }

    /// Classify one candidate Proposal Action.
    ///
    /// The per-submission state predicate after migrations runs on top of
    /// this classification: a check added for it belongs in
    /// `SubmissionChecks` and in `submission_block_detail_sql`, so
    /// activation and the guard keep one answer.
    pub(crate) fn classify(
        &self,
        action: &CompiledAction,
        statement: Option<&OpenWorkStatement>,
    ) -> ActionCarry {
        let Some(predecessor) = self.predecessor else {
            return ActionCarry::BlockAll(BlockDetail::PredecessorUnverified);
        };
        let Some(before) = predecessor
            .actions
            .actions
            .iter()
            .find(|previous| previous.id == action.id)
        else {
            return ActionCarry::BlockAll(BlockDetail::ActionRemoved);
        };
        let resubmit_revisions = match action_block(before, action, statement) {
            Err(block) => return ActionCarry::BlockAll(block),
            Ok(revisions) => revisions,
        };
        ActionCarry::Carry(SubmissionChecks {
            archived_revision: before.definition_revision.clone(),
            resubmit_revisions,
            changed_shapes: self.changed_shapes.clone(),
            ceiling: ceiling(action, self.candidate.entities()),
            authorities: self.authorities.clone(),
        })
    }
}

/// The block every open submission takes from the Action-level comparison,
/// or the frozen revisions a `resubmit` statement names when submissions go
/// on to the per-submission checks.
fn action_block(
    before: &CompiledAction,
    after: &CompiledAction,
    statement: Option<&OpenWorkStatement>,
) -> Result<Option<Vec<String>>, BlockDetail> {
    if !before.execution.is_proposal() || !after.execution.is_proposal() {
        return Err(BlockDetail::NotProposalMode);
    }
    let changes = action_changes(before, after);
    if changes.contains(&ActionChange::ApplicationMode) {
        return Err(BlockDetail::ApplicationModeChanged);
    }
    if !changes.iter().any(|change| change.needs_statement()) {
        return Ok(None);
    }
    match statement {
        Some(OpenWorkStatement::Continue) => Ok(None),
        Some(OpenWorkStatement::Resubmit {
            revisions: Some(revisions),
        }) => Ok(Some(revisions.iter().cloned().collect())),
        Some(OpenWorkStatement::Resubmit { revisions: None }) => {
            Err(BlockDetail::StatementResubmit)
        }
        None => Err(BlockDetail::StatementMissing),
    }
}

/// The change classes between two compiled Proposal forms of one Action.
/// Commit guard labels are presentation copy, and commit evidence rules
/// compare by capability id and contract fingerprint with their subjects
/// and requirements.
fn action_changes(before: &CompiledAction, after: &CompiledAction) -> BTreeSet<ActionChange> {
    let mut changes = BTreeSet::new();
    if let (
        CompiledActionExecution::Proposal { proposal: prior },
        CompiledActionExecution::Proposal { proposal: next },
    ) = (&before.execution, &after.execution)
    {
        if std::mem::discriminant(&prior.application) != std::mem::discriminant(&next.application) {
            changes.insert(ActionChange::ApplicationMode);
        }
    }
    let mut paths = Vec::new();
    differing_members(&comparable(before), &comparable(after), "", &mut paths);
    changes.extend(paths.iter().map(|path| ActionChange::of(path)));
    changes
}

/// The compiled Action as compared: without its definition revision, which
/// every change moves, without guard labels, with commit evidence reduced
/// to what decides it, and with the system grant's derived revisions
/// cleared.
fn comparable(action: &CompiledAction) -> Value {
    let mut action = action.clone();
    action.definition_revision.clear();
    action.requires = crate::model::without_labels(&action.requires);
    if let CompiledActionExecution::Proposal { proposal } = &mut action.execution {
        if let Some(grant) = &mut proposal.system_apply_grant {
            grant.revision.clear();
            grant.action_revision.clear();
        }
    }
    let mut value = serde_json::to_value(&action).expect("compiled Action serializes");
    value["commitEvidence"] = Value::Array(
        action
            .commit_evidence
            .iter()
            .map(|rule| {
                json!({
                    "capability": rule.capability.id,
                    "contractFingerprint": rule.capability.contract_fingerprint,
                    "subjects": rule.subjects,
                    "requires": rule.requires,
                })
            })
            .collect(),
    );
    value
}

/// The paths of the members that differ, descending into the Proposal
/// policy.
fn differing_members(before: &Value, after: &Value, prefix: &str, paths: &mut Vec<String>) {
    let empty = Map::new();
    let before = before.as_object().unwrap_or(&empty);
    let after = after.as_object().unwrap_or(&empty);
    for key in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
        let (left, right) = (before.get(key), after.get(key));
        if left == right {
            continue;
        }
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match (left, right) {
            (Some(left), Some(right))
                if matches!(path.as_str(), "execution" | "execution.proposal") =>
            {
                differing_members(left, right, &path, paths);
            }
            _ => paths.push(path),
        }
    }
}

/// What the candidate's Action may write and read at application, as the
/// target row policies bound it. Automatic application writes and reads
/// through the compiled system grant. Manual application writes what the
/// Action's effects and Function ceilings name, and reads any field of a
/// type a Proposal grant with Apply targets.
fn ceiling(action: &CompiledAction, entities: &BTreeMap<String, CompiledEntity>) -> Value {
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return json!({"write": {}, "read": {}});
    };
    let mut write = BTreeMap::<&str, BTreeMap<&str, BTreeSet<String>>>::new();
    let mut read = Map::new();
    match (&proposal.application, &proposal.system_apply_grant) {
        (CompiledProposalApplication::Automatic { .. }, Some(grant)) => {
            let mut fields = BTreeMap::<&str, BTreeSet<&str>>::new();
            for target in &grant.targets {
                write
                    .entry(target.entity_id.as_str())
                    .or_default()
                    .entry(operation_name(target.operation))
                    .or_default()
                    .extend(target.fields.iter().cloned());
                fields
                    .entry(target.entity_id.as_str())
                    .or_default()
                    .extend(target.read_fields.iter().map(String::as_str));
            }
            for (entity, fields) in fields {
                read.insert(entity.to_owned(), json!(fields));
            }
        }
        _ => {
            for entity in entities.values() {
                for operation in [Operation::Create, Operation::Patch] {
                    let fields =
                        crate::generated_ddl::caller_write_fields(entity, action, operation);
                    if !fields.is_empty() {
                        write
                            .entry(entity.id.as_str())
                            .or_default()
                            .insert(operation_name(operation), fields);
                    }
                }
            }
            for grant in &proposal.permissions {
                if grant
                    .operations
                    .contains(&crate::model::ProposalOperation::Apply)
                {
                    for target in &grant.targets {
                        read.insert(target.entity_id.clone(), Value::Bool(true));
                    }
                }
            }
        }
    }
    json!({"write": write, "read": read})
}

fn operation_name(operation: Operation) -> &'static str {
    match operation {
        Operation::Create => "create",
        Operation::Patch => "patch",
        _ => "other",
    }
}

/// The number of parameters `submission_block_detail_sql` binds.
pub(crate) const SUBMISSION_CHECK_PARAMETERS: usize = 8;

/// The SQL expression that answers, for one open submission `s` (the
/// Proposal state row) and `p` (its frozen submission row), the detail code
/// that blocks it, or NULL when it carries. Parameters, numbered from
/// `first`, in `BoundChecks` order: the Action-level block (text, NULL to go
/// on), the frozen revisions to resubmit (text[]), the archived revision,
/// the replaced activation's package digest and id, the changed shapes
/// (text[]), the ceiling (jsonb) and the declared review authorities
/// (text[]).
///
/// A frozen effect's target keeps the snake-case member names of its
/// tagged form (`entity_id`); every other frozen member is camelCase.
///
/// A read of a guard target or of a commit evidence selector's target
/// field must fall inside the read ceiling: the frozen preconditions name
/// the guard field, the selector, and each target with the values it read.
pub(crate) fn submission_block_detail_sql(first: usize) -> String {
    let [block, resubmit, archived, replaced_digest, replaced_activation, shapes, ceiling, authorities]: [String; SUBMISSION_CHECK_PARAMETERS] =
        std::array::from_fn(|index| format!("${}", first + index));
    let readable = |entity: &str, field: &str| {
        format!(
            "COALESCE({ceiling}::jsonb->'read'->({entity})='true'::jsonb
                OR {ceiling}::jsonb->'read'->({entity}) ? ({field}),false)"
        )
    };
    let guard_field = readable("g->>'recordType'", "g->>'field'");
    let selector_field = readable("t->>'entityId'", "sel.value->>'field'");
    format!(
        "CASE
          WHEN {block}::text IS NOT NULL THEN {block}::text
          WHEN s.action_revision=ANY({resubmit}::text[]) THEN 'statement-resubmit'
          WHEN p.erased_at IS NOT NULL OR NOT (s.action_revision={archived}::text OR EXISTS (
              SELECT 1 FROM registry_internal.registry_proposal_activation_compatibility r
               WHERE r.action_id=s.action_id AND r.proposal_id=s.proposal_id
                 AND r.submission_version=s.submission_version
                 AND r.frozen_action_revision=s.action_revision
                 AND r.effect_digest=p.effect_digest
                 AND r.candidate_package_digest={replaced_digest}::text
                 AND r.activation_id={replaced_activation}::uuid))
            THEN 'not-carried-forward'
          WHEN p.snapshot->'reviewRequirement'->>'type'='required'
               AND NOT COALESCE(p.snapshot->'reviewRequirement'->>'authority'=ANY({authorities}::text[]),false)
            THEN 'review-authority-absent'
          WHEN EXISTS (
              SELECT 1 FROM registry_internal.registry_proposal_targets t
               WHERE t.action_id=p.action_id AND t.proposal_id=p.proposal_id
                 AND t.submission_version=p.submission_version
                 AND t.target_entity_id=ANY({shapes}::text[]))
            THEN 'shape-changed'
          WHEN EXISTS (
              SELECT 1 FROM jsonb_array_elements(COALESCE(p.snapshot->'effects','[]'::jsonb)) e
              CROSS JOIN LATERAL jsonb_array_elements(COALESCE(e->'fieldChanges','[]'::jsonb)) f
               WHERE NOT COALESCE({ceiling}::jsonb->'write'->(e->'target'->>'entity_id')
                     ->(e->>'operation') ? (f->>'field'),false))
            OR EXISTS (
              SELECT 1 FROM jsonb_array_elements(
                  COALESCE(p.snapshot#>'{{applicationPreconditions,contract}}','[]'::jsonb)) g
               WHERE COALESCE(g->>'field','')<>'' AND NOT {guard_field})
            OR EXISTS (
              SELECT 1 FROM jsonb_array_elements(
                  COALESCE(p.snapshot#>'{{applicationPreconditions,evidence}}','[]'::jsonb)) ev
              CROSS JOIN LATERAL jsonb_each(COALESCE(ev->'subjects','{{}}'::jsonb)) subject
              CROSS JOIN LATERAL jsonb_each(COALESCE(subject.value->'selectors','{{}}'::jsonb)) sel
              JOIN LATERAL jsonb_array_elements(
                  COALESCE(p.snapshot#>'{{applicationPreconditions,targets}}','[]'::jsonb)) t
                ON t->>'id'=sel.value->>'input'
               WHERE sel.value->>'type'='target-field' AND NOT {selector_field})
            OR EXISTS (
              SELECT 1 FROM jsonb_array_elements(
                  COALESCE(p.snapshot#>'{{applicationPreconditions,targets}}','[]'::jsonb)) g
               WHERE NOT COALESCE({ceiling}::jsonb->'read' ? (g->>'entityId'),false)
                  OR (jsonb_typeof({ceiling}::jsonb->'read'->(g->>'entityId'))='array'
                      AND EXISTS (
                        SELECT 1 FROM jsonb_object_keys(COALESCE(g->'values','{{}}'::jsonb)) k
                         WHERE NOT ({ceiling}::jsonb->'read'->(g->>'entityId') ? k))))
            OR EXISTS (
              SELECT 1 FROM jsonb_array_elements(COALESCE(p.snapshot->'inputTargets','[]'::jsonb)) i
               WHERE NOT COALESCE({ceiling}::jsonb->'read' ? (i->>'recordType'),false))
            THEN 'outside-ceiling'
          ELSE NULL
        END"
    )
}

/// The checks as bound parameters, in `submission_block_detail_sql` order
/// except the replaced activation, which the caller binds.
pub(crate) struct BoundChecks {
    pub block: Option<&'static str>,
    pub resubmit_revisions: Option<Vec<String>>,
    pub archived_revision: Option<String>,
    pub changed_shapes: Vec<String>,
    pub ceiling: Value,
    pub authorities: Vec<String>,
}

impl ActionCarry {
    pub(crate) fn bound(&self) -> BoundChecks {
        match self {
            Self::BlockAll(detail) => BoundChecks {
                block: Some(detail.code()),
                resubmit_revisions: None,
                archived_revision: None,
                changed_shapes: Vec::new(),
                ceiling: json!({"write": {}, "read": {}}),
                authorities: Vec::new(),
            },
            Self::Carry(checks) => BoundChecks {
                block: None,
                resubmit_revisions: checks.resubmit_revisions.clone(),
                archived_revision: Some(checks.archived_revision.clone()),
                changed_shapes: checks.changed_shapes.clone(),
                ceiling: checks.ceiling.clone(),
                authorities: checks.authorities.clone(),
            },
        }
    }
}

/// Whether this classification carries every open submission the
/// predecessor's Action could have frozen, decided from the two models
/// alone: no Action-level block and no named resubmission, no change of
/// shape on a type the predecessor's Action writes, a ceiling at least as
/// wide, and the predecessor's review authority still declared. `plan` and
/// the unattended check use it, because whether a Proposal is in flight is
/// not read from the database there.
pub(crate) fn carries_any_frozen_work(
    carry: &ActionCarry,
    before: &CompiledAction,
    predecessor: &CompiledRegistryMigrationBaseline,
) -> bool {
    let ActionCarry::Carry(checks) = carry else {
        return false;
    };
    if checks.resubmit_revisions.is_some() {
        return false;
    }
    let written = before
        .effects
        .iter()
        .map(|effect| effect.target.entity_id.as_str())
        .chain(
            before
                .handler
                .iter()
                .flat_map(|function| &function.writes)
                .map(|write| write.ceiling.target_entity_id.as_str()),
        )
        .collect::<BTreeSet<_>>();
    if checks
        .changed_shapes
        .iter()
        .any(|entity| written.contains(entity.as_str()))
    {
        return false;
    }
    if let CompiledActionExecution::Proposal { proposal } = &before.execution {
        if let CompiledProposalReview::Required { authority, .. } = &proposal.review {
            if !checks.authorities.contains(authority) {
                return false;
            }
        }
    }
    within(&ceiling(before, &predecessor.entities), &checks.ceiling)
}

/// Whether the ceiling `inner` lies inside `outer`.
fn within(inner: &Value, outer: &Value) -> bool {
    let fields = |value: &Value| -> BTreeSet<String> {
        value
            .as_array()
            .map(|fields| {
                fields
                    .iter()
                    .filter_map(|field| field.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let empty = Map::new();
    let writes = inner["write"].as_object().unwrap_or(&empty);
    for (entity, operations) in writes {
        for (operation, inner_fields) in operations.as_object().unwrap_or(&empty) {
            if !fields(inner_fields).is_subset(&fields(&outer["write"][entity][operation])) {
                return false;
            }
        }
    }
    for (entity, inner_read) in inner["read"].as_object().unwrap_or(&empty) {
        match &outer["read"][entity] {
            Value::Bool(true) => {}
            Value::Array(_) if !inner_read.is_boolean() => {
                if !fields(inner_read).is_subset(&fields(&outer["read"][entity])) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_detail_code_is_distinct_and_kebab_case() {
        let codes = BlockDetail::ALL
            .iter()
            .map(|detail| detail.code())
            .collect::<BTreeSet<_>>();
        assert_eq!(codes.len(), BlockDetail::ALL.len());
        assert!(codes
            .iter()
            .all(|code| code.chars().all(|c| c.is_ascii_lowercase() || c == '-')));
    }

    #[test]
    fn unnamed_members_need_a_statement() {
        assert_eq!(
            ActionChange::of("execution.proposal.subject"),
            ActionChange::Unlisted
        );
        assert!(ActionChange::of("route").needs_statement());
        assert_eq!(ActionChange::of("effects"), ActionChange::Plan);
        assert_eq!(ActionChange::of("requires"), ActionChange::CommitGuards);
        assert!(ActionChange::of("execution.proposal.review").needs_statement());
        assert!(!ActionChange::of("inputs").needs_statement());
    }

    #[test]
    fn an_index_is_not_a_shape_change_and_a_field_is() {
        assert!(!changes_record_shape(
            CompiledRegistryChangeCode::IndexAdded
        ));
        assert!(changes_record_shape(
            CompiledRegistryChangeCode::FieldAddedOptional
        ));
    }

    #[test]
    fn a_narrower_ceiling_is_not_within() {
        let wide = json!({"write":{"t":{"patch":["a","b"]}},"read":{"t":true}});
        let narrow = json!({"write":{"t":{"patch":["a"]}},"read":{"t":["a"]}});
        assert!(within(&narrow, &wide));
        assert!(!within(&wide, &narrow));
    }
}
