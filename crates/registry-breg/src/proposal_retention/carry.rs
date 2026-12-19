// SPDX-License-Identifier: Apache-2.0
//! Which open submitted Proposals a successor activation carries.
//!
//! One classification decides for `check`, `plan`, activation and the Apply
//! backstop. It compares each Proposal Action of the verified predecessor
//! archive with the candidate's and gives either a block for every open
//! submission on the Action, or the per-submission checks a carried
//! submission must still pass: its frozen review authority is declared, its
//! frozen exact review pin is the candidate's or its review request may have
//! reached the authority, its Review has a result or the candidate publishes
//! the review context schema it was submitted under, no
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

use super::ProposalRetentionError;
use crate::contract::Operation;
use crate::migration_plan::open_work::{
    changed_inputs, changed_promotions, decide_open_work, open_work_changes, OpenWorkDecision,
    OpenWorkRefusal,
};
use crate::migration_plan::{OpenWorkStatement, ValidatedReviewedMigrationPlan};
use crate::model::{
    CompiledAction, CompiledActionExecution, CompiledEntity, CompiledProposalApplication,
    CompiledProposalReview, CompiledRegistry,
};
use crate::package::{CompiledRegistryChangeCode, CompiledRegistryMigrationBaseline};

/// The reviewed migration's `openWork` statement for each Action, by Action
/// id.
pub type OpenWorkStatements = BTreeMap<String, OpenWorkStatement>;

/// The statements the reviewed migration plan makes for the candidate's
/// Actions, read through [`ValidatedReviewedMigrationPlan::open_work_for`].
/// Without a plan nothing is stated.
pub(crate) fn open_work_statements(
    plan: Option<&ValidatedReviewedMigrationPlan>,
    candidate: &CompiledRegistry,
) -> OpenWorkStatements {
    let Some(plan) = plan else {
        return OpenWorkStatements::new();
    };
    candidate
        .actions()
        .actions
        .iter()
        .filter_map(|action| {
            plan.open_work_for(&action.id)
                .map(|statement| (action.id.clone(), statement.clone()))
        })
        .collect()
}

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
    /// The candidate names another exact review pin, and the review request
    /// carrying the frozen one was never sent.
    ReviewPinChanged,
    /// The candidate's review context schema is not the one the submission
    /// recorded, and its required Review has no result yet.
    ReviewContextChanged,
    /// The submission was frozen before Submit recorded which Evidence
    /// inputs are timestamps, and an input a frozen Evidence requirement
    /// reads changed type or was removed.
    EvidenceInputChanged,
    /// A field a frozen effect writes was removed or changed its contract.
    FieldChanged,
    /// The submission holds a file in a Proposal slot whose promotions into
    /// Record slots differ between the predecessor's Action and the
    /// candidate's. Apply promotes as the active Action says.
    PromotionChanged,
    ShapeChanged,
    OutsideCeiling,
    /// A record a frozen Patch targets moved past its frozen base revision,
    /// or is gone, once the reviewed migrations have run.
    TargetChanged,
}

impl BlockDetail {
    pub const ALL: [Self; 16] = [
        Self::PredecessorUnverified,
        Self::ActionRemoved,
        Self::NotProposalMode,
        Self::ApplicationModeChanged,
        Self::StatementMissing,
        Self::StatementResubmit,
        Self::NotCarriedForward,
        Self::ReviewAuthorityAbsent,
        Self::ReviewPinChanged,
        Self::ReviewContextChanged,
        Self::EvidenceInputChanged,
        Self::FieldChanged,
        Self::PromotionChanged,
        Self::ShapeChanged,
        Self::OutsideCeiling,
        Self::TargetChanged,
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
            Self::ReviewPinChanged => "review-pin-changed",
            Self::ReviewContextChanged => "review-context-changed",
            Self::EvidenceInputChanged => "evidence-input-changed",
            Self::FieldChanged => "field-changed",
            Self::PromotionChanged => "promotion-changed",
            Self::ShapeChanged => "shape-changed",
            Self::OutsideCeiling => "outside-ceiling",
            Self::TargetChanged => "target-changed",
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
enum ActionCarry {
    /// Every open submission not frozen under the candidate's revision
    /// blocks.
    BlockAll(BlockDetail),
    /// Open submissions carry when they pass these checks.
    Carry(Box<SubmissionChecks>),
}

/// The per-submission checks of a carried Action, as SQL parameters.
#[derive(Clone, Debug)]
struct SubmissionChecks {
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
    /// The candidate Action's exact review pin, when it names one.
    pub review_pin: Option<Value>,
    /// Inputs of the predecessor's Action whose type changed or that the
    /// candidate's Action no longer declares.
    pub changed_inputs: Vec<String>,
    /// `{type:[field]}`: fields removed or changed in contract since the
    /// predecessor baseline.
    pub changed_fields: Value,
    /// The Proposal slots whose promotions the candidate's Action changes.
    pub changed_promotions: Vec<String>,
    /// The tables, by Record type, of the types the candidate's Action may
    /// write and the predecessor already stored under the same table.
    pub stored_tables: BTreeMap<String, String>,
}

/// What one activation compares every Proposal Action against: the
/// verified predecessor archive and what the package change does to Record
/// shapes, computed once.
pub(crate) struct ActivationCarry<'a> {
    candidate: &'a CompiledRegistry,
    predecessor: Option<&'a CompiledRegistryMigrationBaseline>,
    changed_shapes: Vec<String>,
    changed_fields: Value,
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
        let shape_changes = predecessor
            .map(|predecessor| {
                crate::package::compiled_registry_change_set_from_baseline(
                    predecessor,
                    candidate,
                    &predecessor.package_digest,
                )
                .changes
                .into_iter()
                .filter(|change| changes_record_shape(change.code))
                .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let changed_shapes = shape_changes
            .iter()
            .filter_map(|change| change.target.record_type_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut changed_fields = BTreeMap::<String, BTreeSet<String>>::new();
        for change in &shape_changes {
            if let (
                crate::package::CompiledRegistryChangeTargetKind::Field,
                Some(entity),
                Some(field),
            ) = (
                change.target.kind,
                &change.target.record_type_id,
                &change.target.member_id,
            ) {
                changed_fields
                    .entry(entity.clone())
                    .or_default()
                    .insert(field.clone());
            }
        }
        Self {
            candidate,
            predecessor,
            changed_shapes,
            changed_fields: json!(changed_fields),
            authorities: candidate
                .review_authorities()
                .iter()
                .map(|authority| authority.id.clone())
                .collect(),
        }
    }

    /// The checks activation runs on the open submissions of one candidate
    /// Proposal Action.
    pub(crate) fn checks(
        &self,
        action: &CompiledAction,
        statement: Option<&OpenWorkStatement>,
    ) -> Result<BoundChecks, ProposalRetentionError> {
        let context = crate::compiler::review_context::compile_schema(self.candidate, action)
            .map_err(|_| ProposalRetentionError::Unavailable)?;
        Ok(self
            .classify(action, statement)
            .bound(context.map(|context| context.revision)))
    }

    /// Classify one candidate Proposal Action.
    ///
    /// The per-submission state predicate after migrations runs on top of
    /// this classification: a check added for it belongs in
    /// `SubmissionChecks` and in `submission_block_detail_sql`, so
    /// activation and the guard keep one answer.
    fn classify(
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
        let ceiling = ceiling(action, self.candidate.entities());
        let stored_tables = ceiling["write"]
            .as_object()
            .into_iter()
            .flat_map(|types| types.keys())
            .filter_map(|entity| {
                let table = &self.candidate.entities().get(entity)?.physical_table;
                (predecessor.entities.get(entity)?.physical_table == *table)
                    .then(|| (entity.clone(), table.clone()))
            })
            .collect();
        ActionCarry::Carry(Box::new(SubmissionChecks {
            archived_revision: before.definition_revision.clone(),
            resubmit_revisions,
            changed_shapes: self.changed_shapes.clone(),
            ceiling,
            authorities: self.authorities.clone(),
            review_pin: exact_review_pin(action),
            changed_inputs: changed_inputs(before, action),
            changed_fields: self.changed_fields.clone(),
            changed_promotions: changed_promotions(before, action),
            stored_tables,
        }))
    }
}

/// The block every open submission takes from the Action-level comparison,
/// or the frozen revisions a `resubmit` statement names when submissions go
/// on to the per-submission checks. The change classes and the statement
/// rule are the reviewed migration's ([`open_work_changes`],
/// [`decide_open_work`]); a swap between manual and automatic application
/// blocks whatever the statement says, because the frozen submission was
/// accepted for one way of applying.
fn action_block(
    before: &CompiledAction,
    after: &CompiledAction,
    statement: Option<&OpenWorkStatement>,
) -> Result<Option<Vec<String>>, BlockDetail> {
    let (
        CompiledActionExecution::Proposal { proposal: prior },
        CompiledActionExecution::Proposal { proposal: next },
    ) = (&before.execution, &after.execution)
    else {
        return Err(BlockDetail::NotProposalMode);
    };
    if std::mem::discriminant(&prior.application) != std::mem::discriminant(&next.application) {
        return Err(BlockDetail::ApplicationModeChanged);
    }
    match decide_open_work(&open_work_changes(before, Some(after)), statement) {
        OpenWorkDecision::NoStatementNeeded
        | OpenWorkDecision::Continue
        | OpenWorkDecision::Refused(OpenWorkRefusal::StatementUnused) => Ok(None),
        OpenWorkDecision::Resubmit {
            revisions: Some(revisions),
        } => Ok(Some(revisions)),
        OpenWorkDecision::Resubmit { revisions: None } => Err(BlockDetail::StatementResubmit),
        OpenWorkDecision::BlockReviewAuthorityAbsent { .. } => {
            Err(BlockDetail::ReviewAuthorityAbsent)
        }
        OpenWorkDecision::Refused(
            OpenWorkRefusal::StatementRequired { .. } | OpenWorkRefusal::ContinueRefused { .. },
        ) => Err(BlockDetail::StatementMissing),
    }
}

/// The review policy an Action names by exact version and digest. `None` for
/// an ID-only selection, which leaves the version to the authority, and for an
/// Action that needs no review.
pub(crate) fn exact_review_pin(action: &CompiledAction) -> Option<Value> {
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return None;
    };
    match &proposal.review {
        CompiledProposalReview::Required { policy, .. }
            if policy.version.is_some() && policy.digest.is_some() =>
        {
            Some(json!({"id": policy.id, "version": policy.version, "digest": policy.digest}))
        }
        _ => None,
    }
}

/// The SQL condition that frozen row `p` names an exact review pin other than
/// `pin`, a jsonb expression that is NULL when the candidate names none.
pub(crate) fn review_pin_differs_sql(pin: &str) -> String {
    format!(
        "COALESCE(p.snapshot->'reviewRequirement'->'policy' ?& ARRAY['version','digest']
            AND p.snapshot->'reviewRequirement'->'policy'<>{pin}::jsonb,false)"
    )
}

/// The SQL condition that frozen row `p` waits on a required Review whose
/// reviewers would read it through another review context schema than the one
/// it was submitted under. `context` is the candidate's schema revision, NULL
/// when its Action publishes none. A stored result of any status ends the
/// Review, so nothing is left to read. A submission that recorded no
/// revision never matches.
fn review_context_differs_sql(context: &str) -> String {
    format!(
        "COALESCE(p.snapshot ? 'contextSchemaRevision'
            AND p.snapshot->>'contextSchemaRevision' IS DISTINCT FROM {context}::text
            AND p.snapshot->'reviewRequirement'->>'type'='required'
            AND NOT EXISTS (
              SELECT 1 FROM registry_internal.registry_proposal_review_results v
               WHERE v.action_id=p.action_id AND v.proposal_id=p.proposal_id
                 AND v.submission_version=p.submission_version),false)"
    )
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
pub(crate) const SUBMISSION_CHECK_PARAMETERS: usize = 13;

/// The SQL expression that answers, for one open submission `s` (the
/// Proposal state row) and `p` (its frozen submission row), the detail code
/// that blocks it, or NULL when it carries. `$2` is the candidate Action's
/// revision, as every caller binds it. A submission already frozen under that
/// revision is checked for its review context alone: an additional form's
/// inputs are part of that schema and not of the Action revision. The other
/// parameters, numbered from
/// `first`, in `BoundChecks` order: the Action-level block (text, NULL to go
/// on), the frozen revisions to resubmit (text[]), the archived revision,
/// the replaced activation's package digest and id, the changed shapes
/// (text[]), the ceiling (jsonb), the declared review authorities (text[]),
/// the changed inputs (text[]), the changed fields (jsonb), the exact
/// review pin (jsonb, NULL when the Action names none), the review context
/// schema revision (text, NULL when the Action publishes none) and the
/// Proposal slots whose promotions changed (text[]).
///
/// A changed review pin blocks only a submission whose review request was
/// certainly never sent: no hand-off row, or one still pending with no
/// attempt, the line a withdrawal draws when it cancels the row locally. One
/// that may have been sent carries, and the hand-off worker settles it.
///
/// The checks run after the reviewed migrations, in the activation
/// transaction, so a record a frozen Patch targets is read as the migrations
/// left it, from `stored_tables`.
///
/// A frozen effect's target keeps the snake-case member names of its
/// tagged form (`entity_id`); every other frozen member is camelCase.
///
/// A read of a guard target or of a commit evidence selector's target
/// field must fall inside the read ceiling: the frozen preconditions name
/// the guard field, the selector, and each target with the values it read.
fn submission_block_detail_sql(first: usize, stored_tables: &BTreeMap<String, String>) -> String {
    let [block, resubmit, archived, replaced_digest, replaced_activation, shapes, ceiling, authorities, inputs, fields, review_pin, context, promotions]: [String; SUBMISSION_CHECK_PARAMETERS] =
        std::array::from_fn(|index| format!("${}", first + index));
    let moved_targets = stored_tables
        .iter()
        .map(|(entity, table)| {
            format!(
                "EXISTS (
              SELECT 1 FROM registry_internal.registry_proposal_targets t
              LEFT JOIN registry_data.{table} r ON r.record_id=t.target_record_id
               WHERE t.action_id=p.action_id AND t.proposal_id=p.proposal_id
                 AND t.submission_version=p.submission_version
                 AND t.target_entity_id={entity} AND t.operation='patch'
                 AND r.record_revision IS DISTINCT FROM t.expected_revision)",
                table = crate::generated_ddl::quote_identifier(table),
                entity = crate::generated_ddl::quote_literal(entity),
            )
        })
        .collect::<Vec<_>>();
    let moved_targets = if moved_targets.is_empty() {
        "FALSE".to_owned()
    } else {
        moved_targets.join(" OR ")
    };
    let review_pin_differs = review_pin_differs_sql(&review_pin);
    let review_context_differs = review_context_differs_sql(&context);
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
          WHEN s.action_revision=$2::text
            THEN CASE WHEN {review_context_differs} THEN 'review-context-changed' END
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
          WHEN {review_pin_differs} AND NOT EXISTS (
              SELECT 1 FROM registry_internal.registry_proposal_review_submissions h
               WHERE h.action_id=p.action_id AND h.proposal_id=p.proposal_id
                 AND h.submission_version=p.submission_version
                 AND NOT (h.state='pending' AND h.attempt_count=0))
            THEN 'review-pin-changed'
          WHEN {review_context_differs} THEN 'review-context-changed'
          WHEN NOT COALESCE(p.snapshot->'applicationPreconditions' ? 'evidenceTimestampInputs',false)
               AND EXISTS (
              SELECT 1 FROM jsonb_array_elements(
                  COALESCE(p.snapshot#>'{{applicationPreconditions,evidence}}','[]'::jsonb)) ev
              CROSS JOIN LATERAL jsonb_array_elements(COALESCE(ev->'requires','[]'::jsonb)) r
               WHERE r->'expected'->>'kind'='from-input'
                 AND r->'expected'->>'input'=ANY({inputs}::text[]))
            THEN 'evidence-input-changed'
          WHEN EXISTS (
              SELECT 1 FROM jsonb_array_elements(COALESCE(p.snapshot->'effects','[]'::jsonb)) e
              CROSS JOIN LATERAL jsonb_array_elements(COALESCE(e->'fieldChanges','[]'::jsonb)) f
               WHERE COALESCE({fields}::jsonb->(e->'target'->>'entity_id') ? (f->>'field'),false))
            THEN 'field-changed'
          WHEN COALESCE(p.snapshot->'attachments' ?| {promotions}::text[],false)
            THEN 'promotion-changed'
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
          WHEN {moved_targets} THEN 'target-changed'
          ELSE NULL
        END"
    )
}

/// The checks of one Action as the SQL predicate and its bound parameters.
pub(crate) struct BoundChecks {
    block: Option<&'static str>,
    resubmit_revisions: Option<Vec<String>>,
    archived_revision: Option<String>,
    changed_shapes: Vec<String>,
    ceiling: Value,
    authorities: Vec<String>,
    changed_inputs: Vec<String>,
    changed_fields: Value,
    review_pin: Option<Value>,
    context_schema_revision: Option<String>,
    changed_promotions: Vec<String>,
    stored_tables: BTreeMap<String, String>,
}

impl BoundChecks {
    /// The checks without the record reads `target-changed` needs. Record
    /// tables force row-level security on the migration role, so only the
    /// activation transaction, which lifts that force for [`Self::tables`],
    /// reads them; the guard and `bregctl plan` leave that check out.
    pub(crate) fn without_record_reads(mut self) -> Self {
        self.stored_tables.clear();
        self
    }

    /// The record tables `target-changed` reads.
    pub(crate) fn tables(&self) -> impl Iterator<Item = &String> {
        self.stored_tables.values()
    }

    /// The expression that gives the detail code blocking submission `s`
    /// with frozen row `p`, or NULL when it carries; its parameters start
    /// at `first`.
    pub(crate) fn detail_sql(&self, first: usize) -> String {
        submission_block_detail_sql(first, &self.stored_tables)
    }

    /// The parameters of `detail_sql`, in order, with the replaced
    /// activation's package digest and id.
    pub(crate) fn params<'a>(
        &'a self,
        replaced_digest: &'a (dyn tokio_postgres::types::ToSql + Sync),
        replaced_activation: &'a (dyn tokio_postgres::types::ToSql + Sync),
    ) -> [&'a (dyn tokio_postgres::types::ToSql + Sync); SUBMISSION_CHECK_PARAMETERS] {
        [
            &self.block,
            &self.resubmit_revisions,
            &self.archived_revision,
            replaced_digest,
            replaced_activation,
            &self.changed_shapes,
            &self.ceiling,
            &self.authorities,
            &self.changed_inputs,
            &self.changed_fields,
            &self.review_pin,
            &self.context_schema_revision,
            &self.changed_promotions,
        ]
    }
}

impl ActionCarry {
    /// `context_schema_revision` is the candidate's, whatever the Action-level
    /// answer is.
    fn bound(self, context_schema_revision: Option<String>) -> BoundChecks {
        match self {
            Self::BlockAll(detail) => BoundChecks {
                block: Some(detail.code()),
                resubmit_revisions: None,
                archived_revision: None,
                changed_shapes: Vec::new(),
                ceiling: json!({"write": {}, "read": {}}),
                authorities: Vec::new(),
                changed_inputs: Vec::new(),
                changed_fields: json!({}),
                review_pin: None,
                context_schema_revision,
                changed_promotions: Vec::new(),
                stored_tables: BTreeMap::new(),
            },
            Self::Carry(checks) => BoundChecks {
                block: None,
                resubmit_revisions: checks.resubmit_revisions,
                archived_revision: Some(checks.archived_revision),
                changed_shapes: checks.changed_shapes,
                ceiling: checks.ceiling,
                authorities: checks.authorities,
                changed_inputs: checks.changed_inputs,
                changed_fields: checks.changed_fields,
                review_pin: checks.review_pin,
                context_schema_revision,
                changed_promotions: checks.changed_promotions,
                stored_tables: checks.stored_tables,
            },
        }
    }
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
    fn an_index_is_not_a_shape_change_and_a_field_is() {
        assert!(!changes_record_shape(
            CompiledRegistryChangeCode::IndexAdded
        ));
        assert!(changes_record_shape(
            CompiledRegistryChangeCode::FieldAddedOptional
        ));
    }
}
