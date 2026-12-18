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
use crate::migration_plan::open_work::{
    changed_inputs, decide_open_work, open_work_changes, OpenWorkDecision, OpenWorkRefusal,
};
use crate::migration_plan::{OpenWorkStatement, ValidatedReviewedMigrationPlan};
use crate::model::{
    CompiledAction, CompiledActionExecution, CompiledEntity, CompiledProposalApplication,
    CompiledRegistry,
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
    /// The submission was frozen before Submit recorded which Evidence
    /// inputs are timestamps, and an input a frozen Evidence requirement
    /// reads changed type or was removed.
    EvidenceInputChanged,
    /// A field a frozen effect writes was removed or changed its contract.
    FieldChanged,
    ShapeChanged,
    OutsideCeiling,
    /// A record a frozen Patch targets moved past its frozen base revision,
    /// or is gone, once the reviewed migrations have run.
    TargetChanged,
}

impl BlockDetail {
    pub const ALL: [Self; 13] = [
        Self::PredecessorUnverified,
        Self::ActionRemoved,
        Self::NotProposalMode,
        Self::ApplicationModeChanged,
        Self::StatementMissing,
        Self::StatementResubmit,
        Self::NotCarriedForward,
        Self::ReviewAuthorityAbsent,
        Self::EvidenceInputChanged,
        Self::FieldChanged,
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
            Self::EvidenceInputChanged => "evidence-input-changed",
            Self::FieldChanged => "field-changed",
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
pub(crate) enum ActionCarry {
    /// Every open submission not frozen under the candidate's revision
    /// blocks.
    BlockAll(BlockDetail),
    /// Open submissions carry when they pass these checks.
    Carry(Box<SubmissionChecks>),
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
    /// Inputs of the predecessor's Action whose type changed or that the
    /// candidate's Action no longer declares.
    pub changed_inputs: Vec<String>,
    /// `{type:[field]}`: fields removed or changed in contract since the
    /// predecessor baseline.
    pub changed_fields: Value,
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
            changed_inputs: changed_inputs(before, action),
            changed_fields: self.changed_fields.clone(),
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
pub(crate) const SUBMISSION_CHECK_PARAMETERS: usize = 10;

/// The SQL expression that answers, for one open submission `s` (the
/// Proposal state row) and `p` (its frozen submission row), the detail code
/// that blocks it, or NULL when it carries. Parameters, numbered from
/// `first`, in `BoundChecks` order: the Action-level block (text, NULL to go
/// on), the frozen revisions to resubmit (text[]), the archived revision,
/// the replaced activation's package digest and id, the changed shapes
/// (text[]), the ceiling (jsonb), the declared review authorities (text[]),
/// the changed inputs (text[]) and the changed fields (jsonb).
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
    let [block, resubmit, archived, replaced_digest, replaced_activation, shapes, ceiling, authorities, inputs, fields]: [String; SUBMISSION_CHECK_PARAMETERS] =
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
        ]
    }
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
                changed_inputs: Vec::new(),
                changed_fields: json!({}),
                stored_tables: BTreeMap::new(),
            },
            Self::Carry(checks) => BoundChecks {
                block: None,
                resubmit_revisions: checks.resubmit_revisions.clone(),
                archived_revision: Some(checks.archived_revision.clone()),
                changed_shapes: checks.changed_shapes.clone(),
                ceiling: checks.ceiling.clone(),
                authorities: checks.authorities.clone(),
                changed_inputs: checks.changed_inputs.clone(),
                changed_fields: checks.changed_fields.clone(),
                stored_tables: checks.stored_tables.clone(),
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
#[cfg(feature = "tooling")]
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
    // A snapshot frozen before Submit recorded the Evidence timestamp inputs
    // may be open, and the per-submission checks block it.
    if crate::model::CompiledCommitEvidence::requirement_inputs(&before.commit_evidence)
        .iter()
        .any(|input| checks.changed_inputs.iter().any(|changed| changed == input))
    {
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
        if let crate::model::CompiledProposalReview::Required { authority, .. } = &proposal.review {
            if !checks.authorities.contains(authority) {
                return false;
            }
        }
    }
    within(&ceiling(before, &predecessor.entities), &checks.ceiling)
}

/// Whether the ceiling `inner` lies inside `outer`.
#[cfg(any(feature = "tooling", test))]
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
