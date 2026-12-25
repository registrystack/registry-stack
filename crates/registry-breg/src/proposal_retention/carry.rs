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
use crate::action_continuation::{fields_open_submissions_ignore, AddedFields, WriteRules};
use crate::contract::Operation;
use crate::migration_plan::open_work::{
    application_mode_switches, changed_inputs, changed_promotions, decide_open_work,
    open_work_changes, OpenWorkDecision, OpenWorkRefusal,
};
use crate::migration_plan::{OpenWorkStatement, ValidatedReviewedMigrationPlan};
use crate::model::{
    CompiledAction, CompiledActionExecution, CompiledEntity, CompiledProposalApplication,
    CompiledProposalReview, CompiledRegistry,
};
use crate::package::{
    CompiledRegistryChange, CompiledRegistryChangeCode, CompiledRegistryMigrationBaseline,
    VerifiedPredecessorPackage,
};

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
    /// The Action moved between manual and automatic application.
    ApplicationModeChanged,
    /// Generated identifiers moved between Submit and Apply.
    IdentifierAllocationChanged,
    /// A change needs an `openWork` statement and the migration gives none.
    StatementMissing,
    StatementResubmit,
    /// The submission did not stand under the replaced activation: it is
    /// frozen under neither the archived revision nor a carry row, or the
    /// archive holds no such Proposal Action.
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
    /// The candidate names the capability of a frozen Evidence rule under a
    /// contract that asks something else, or no longer answers an output the
    /// rule reads as it did.
    EvidenceChanged,
    /// The submission was frozen under a guard and Evidence evaluation this
    /// release no longer runs.
    EvaluationContractRetired,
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
    pub const ALL: [Self; 17] = [
        Self::PredecessorUnverified,
        Self::ApplicationModeChanged,
        Self::IdentifierAllocationChanged,
        Self::StatementMissing,
        Self::StatementResubmit,
        Self::NotCarriedForward,
        Self::ReviewAuthorityAbsent,
        Self::ReviewPinChanged,
        Self::ReviewContextChanged,
        Self::EvidenceInputChanged,
        Self::EvidenceChanged,
        Self::EvaluationContractRetired,
        Self::FieldChanged,
        Self::PromotionChanged,
        Self::ShapeChanged,
        Self::OutsideCeiling,
        Self::TargetChanged,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Self::PredecessorUnverified => "predecessor-unverified",
            Self::ApplicationModeChanged => "application-mode-changed",
            Self::IdentifierAllocationChanged => "identifier-allocation-changed",
            Self::StatementMissing => "statement-missing",
            Self::StatementResubmit => "statement-resubmit",
            Self::NotCarriedForward => "not-carried-forward",
            Self::ReviewAuthorityAbsent => "review-authority-absent",
            Self::ReviewPinChanged => "review-pin-changed",
            Self::ReviewContextChanged => "review-context-changed",
            Self::EvidenceInputChanged => "evidence-input-changed",
            Self::EvidenceChanged => "evidence-changed",
            Self::EvaluationContractRetired => "evaluation-contract-retired",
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
        | Code::FieldRequiredWhenAdded
        | Code::FieldRequiredWhenChanged
        | Code::FieldRequiredWhenRemoved
        | Code::FieldAllowedWhenAdded
        | Code::FieldAllowedWhenChanged
        | Code::FieldAllowedWhenRemoved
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
        | Code::EntityHierarchyAdded
        | Code::EntityHierarchyChanged
        | Code::EntityHierarchyRemoved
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

/// What activation checks on the open submissions of one candidate Proposal
/// Action, as the SQL predicate and its bound parameters.
#[derive(Default)]
pub(crate) struct SubmissionChecks {
    /// The detail that blocks every open submission not frozen under the
    /// candidate's revision. The checks below it are then never read.
    block: Option<&'static str>,
    /// The candidate's review context schema revision, whatever `block` says.
    context_schema_revision: Option<String>,
    /// The revision the archive stored for the Action.
    archived_revision: Option<String>,
    /// Frozen revisions the reviewed migration asks to resubmit.
    resubmit_revisions: Option<Vec<String>>,
    /// Record types whose shape differs from the predecessor baseline.
    changed_shapes: Vec<String>,
    /// `{"write":{type:{operation:[field]}},"read":{type:true|[field]}}`:
    /// what the candidate's Action may write and read. `true` reads any
    /// field of the type.
    ceiling: Value,
    /// The review authorities the candidate declares.
    authorities: Vec<String>,
    /// The candidate Action's exact review pin, when it names one.
    review_pin: Option<Value>,
    /// Inputs of the predecessor's Action whose type changed or that the
    /// candidate's Action no longer declares.
    changed_inputs: Vec<String>,
    /// What the candidate Action's Evidence rules ask, by capability.
    evidence_terms: Value,
    /// `{type:[field]}`: fields removed or changed in contract since the
    /// predecessor baseline.
    changed_fields: Value,
    /// The Proposal slots whose promotions the candidate's Action changes.
    changed_promotions: Vec<String>,
    /// The tables, by Record type, of the types the candidate's Action may
    /// write and the predecessor already stored under the same table.
    stored_tables: BTreeMap<String, String>,
    /// Record types a reviewed data step rewrites.
    rewritten_types: Vec<String>,
    /// Whether those steps are still to run. A check before them counts a
    /// frozen Patch target of a rewritten type as moved; activation reads the
    /// target as they left it.
    rewrites_pending: bool,
}

/// The verified package an activation replaces.
#[derive(Clone, Copy)]
pub(crate) struct ReplacedPackage<'a> {
    pub(crate) model: &'a CompiledRegistryMigrationBaseline,
    /// Absent where the caller holds the model alone, which does not state the
    /// time zone or the hook deliveries. Every added field then changes the
    /// shape of its Record type.
    archive: Option<&'a VerifiedPredecessorPackage>,
}

impl<'a> From<&'a CompiledRegistryMigrationBaseline> for ReplacedPackage<'a> {
    fn from(model: &'a CompiledRegistryMigrationBaseline) -> Self {
        Self {
            model,
            archive: None,
        }
    }
}

impl<'a> From<&'a VerifiedPredecessorPackage> for ReplacedPackage<'a> {
    fn from(archive: &'a VerifiedPredecessorPackage) -> Self {
        Self {
            model: archive.migration_baseline(),
            archive: Some(archive),
        }
    }
}

/// What one activation compares every Proposal Action against: the
/// verified predecessor archive and what the package change does to Record
/// shapes, computed once.
pub(crate) struct ActivationCarry<'a> {
    candidate: &'a CompiledRegistry,
    predecessor: Option<&'a CompiledRegistryMigrationBaseline>,
    shape_changes: Vec<CompiledRegistryChange>,
    /// By Proposal Action, the added fields that are no shape change to its
    /// open submissions.
    ignored_fields: BTreeMap<String, AddedFields>,
    changed_fields: Value,
    authorities: Vec<String>,
}

impl<'a> ActivationCarry<'a> {
    /// `predecessor` must come from the verified active package archive,
    /// never from the candidate's own copy of it, which the candidate's
    /// author controls.
    pub(crate) fn new(
        candidate: &'a CompiledRegistry,
        predecessor: Option<ReplacedPackage<'a>>,
    ) -> Self {
        let ignored_fields = predecessor
            .and_then(|predecessor| WriteRules::archived(predecessor.archive?))
            .map(|active| fields_open_submissions_ignore(&active, candidate))
            .unwrap_or_default();
        let predecessor = predecessor.map(|predecessor| predecessor.model);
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
            shape_changes,
            ignored_fields,
            changed_fields: json!(changed_fields),
            authorities: candidate
                .review_authorities()
                .iter()
                .map(|authority| authority.id.clone())
                .collect(),
        }
    }

    /// The Record types whose shape changes for the open submissions on
    /// `action`.
    fn changed_shapes(&self, action: &CompiledAction) -> Vec<String> {
        let ignored = self.ignored_fields.get(&action.id);
        self.shape_changes
            .iter()
            .filter_map(|change| {
                let record_type = change.target.record_type_id.as_ref()?;
                let ignores = change.code == CompiledRegistryChangeCode::FieldAddedOptional
                    && change.target.member_id.as_ref().is_some_and(|field| {
                        ignored
                            .and_then(|types| types.get(record_type))
                            .is_some_and(|fields| fields.contains(field))
                    });
                (!ignores).then(|| record_type.clone())
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// The checks activation runs on the open submissions of one candidate
    /// Proposal Action.
    pub(crate) fn checks(
        &self,
        action: &CompiledAction,
        statement: Option<&OpenWorkStatement>,
    ) -> Result<SubmissionChecks, ProposalRetentionError> {
        let context = crate::compiler::review_context::compile_schema(self.candidate, action)
            .map_err(|_| ProposalRetentionError::Unavailable)?;
        let checks = self
            .classify(action, statement)
            .unwrap_or_else(|detail| SubmissionChecks {
                block: Some(detail.code()),
                ..SubmissionChecks::default()
            });
        Ok(SubmissionChecks {
            context_schema_revision: context.map(|context| context.revision),
            ..checks
        })
    }

    /// Classify one candidate Proposal Action, or answer the detail that
    /// blocks all its open submissions.
    ///
    /// The per-submission state predicate after migrations runs on top of
    /// this classification: a check added for it belongs in
    /// `SubmissionChecks` and in `submission_block_detail_sql`, so
    /// activation and the guard keep one answer.
    fn classify(
        &self,
        action: &CompiledAction,
        statement: Option<&OpenWorkStatement>,
    ) -> Result<SubmissionChecks, BlockDetail> {
        let Some(predecessor) = self.predecessor else {
            return Err(BlockDetail::PredecessorUnverified);
        };
        let Some(before) = predecessor
            .actions
            .actions
            .iter()
            .find(|previous| previous.id == action.id)
        else {
            return Err(BlockDetail::NotCarriedForward);
        };
        let resubmit_revisions = action_block(before, action, statement)?;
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
        Ok(SubmissionChecks {
            archived_revision: Some(before.definition_revision.clone()),
            resubmit_revisions,
            changed_shapes: self.changed_shapes(action),
            ceiling,
            authorities: self.authorities.clone(),
            review_pin: exact_review_pin(action),
            changed_inputs: changed_inputs(before, action),
            evidence_terms: crate::commit_evidence::evidence_terms(&action.commit_evidence),
            changed_fields: self.changed_fields.clone(),
            changed_promotions: changed_promotions(before, action),
            stored_tables,
            ..SubmissionChecks::default()
        })
    }
}

/// The block every open submission takes from the Action-level comparison,
/// or the frozen revisions a `resubmit` statement names when submissions go
/// on to the per-submission checks. The change classes and the statement
/// rule are the reviewed migration's ([`open_work_changes`],
/// [`decide_open_work`]). A change in application mode or allocation timing
/// blocks every submission, including previously carried revisions.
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
        return Err(BlockDetail::NotCarriedForward);
    };
    if application_mode_switches(prior, next) {
        return Err(BlockDetail::ApplicationModeChanged);
    }
    if prior.allocate_identifiers != next.allocate_identifiers {
        return Err(BlockDetail::IdentifierAllocationChanged);
    }
    match decide_open_work(&open_work_changes(before, after), statement) {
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

/// The SQL condition that frozen row `p` was evaluated under a contract this
/// release does not run.
fn evaluation_retired_sql() -> String {
    format!(
        "p.erased_at IS NULL AND NOT COALESCE(p.snapshot->'evaluationContract' IN ({}),false)",
        crate::proposal_workflow::ACCEPTED_EVALUATION_CONTRACTS
            .iter()
            .map(|contract| format!("'{contract}'::jsonb"))
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// The SQL condition that a frozen Evidence rule of row `p` cannot be asked
/// through the contract the candidate names for its capability. `terms` is
/// [`crate::commit_evidence::evidence_terms`] of the candidate's Action, and
/// the frozen side leaves out the same members. A capability the candidate no
/// longer names differs too: nothing would keep its frozen contract current,
/// so an approved submission could wait on it with no retry that succeeds.
fn evidence_differs_sql(terms: &str) -> String {
    let members = |names: &[&str]| format!("'{{{}}}'::text[]", names.join(","));
    format!(
        "EXISTS (
              SELECT 1 FROM jsonb_array_elements(
                  COALESCE(p.snapshot#>'{{applicationPreconditions,evidence}}','[]'::jsonb)) ev
              CROSS JOIN LATERAL (
                  SELECT {terms}::jsonb->(ev#>>'{{capability,id}}') AS terms) named
               WHERE (ev->'capability')-{capability} IS DISTINCT FROM named.terms->'capability'
                 OR (ev#>'{{capability,definition}}')-{definition}
                    IS DISTINCT FROM named.terms->'definition'
                 OR EXISTS (
                   SELECT 1 FROM jsonb_array_elements_text(ev#>'{{capability,outputs}}') handle
                    WHERE NOT EXISTS (
                      SELECT 1 FROM jsonb_array_elements(ev#>'{{capability,definition,concepts}}') held
                       WHERE held->>'handle'=handle
                         AND held-'label'=named.terms->'outputs'->handle)))",
        capability = members(&crate::commit_evidence::CAPABILITY_MEMBERS_OUTSIDE_TERMS),
        definition = members(&crate::commit_evidence::DEFINITION_MEMBERS_OUTSIDE_TERMS),
    )
}

/// The number of parameters `submission_block_detail_sql` binds.
pub(crate) const SUBMISSION_CHECK_PARAMETERS: usize = 14;

/// The SQL expression that answers, for one open submission `s` (the
/// Proposal state row) and `p` (its frozen submission row), the detail code
/// that blocks it, or NULL when it carries. `$2` is the candidate Action's
/// revision, as every caller binds it. A submission already frozen under that
/// revision is checked only for its review context, since an additional form's
/// inputs are part of that schema and not of the Action revision, and for its
/// evaluation contract, which belongs to the release. The other
/// parameters, numbered from
/// `first`, in `SubmissionChecks::params` order: the Action-level block (text, NULL to go
/// on), the frozen revisions to resubmit (text[]), the archived revision,
/// the replaced activation's package digest and id, the changed shapes
/// (text[]), the ceiling (jsonb), the declared review authorities (text[]),
/// the changed inputs (text[]), the changed fields (jsonb), the exact
/// review pin (jsonb, NULL when the Action names none), the review context
/// schema revision (text, NULL when the Action publishes none), the
/// Proposal slots whose promotions changed (text[]) and what the candidate's
/// Evidence rules ask (jsonb).
///
/// A changed review pin blocks only a submission whose review request was
/// certainly never sent: no hand-off row, or one still pending with no
/// attempt, the line a withdrawal draws when it cancels the row locally. One
/// that may have been sent carries, and the hand-off worker settles it.
///
/// The checks run after the reviewed migrations, in the activation
/// transaction, so a record a frozen Patch targets is read as the migrations
/// left it, from `stored_tables`. A Proposal already blocked is not checked
/// for it: an application refusal may be that very move, and its block
/// already asks for the Rebase.
///
/// A frozen effect's target keeps the snake-case member names of its
/// tagged form (`entity_id`); every other frozen member is camelCase.
///
/// A read of a guard target or of a commit evidence selector's target
/// field must fall inside the read ceiling. Submit freezes each target with
/// the value of every field its guards read, however deep in a predicate, and
/// refuses a snapshot that misses one, so the keys of a target's `values` are
/// the guard fields.
///
/// A commit evidence rule names the inputs its predicate reads in
/// `whenInputIds`. The older `requires` member is read as well, for a
/// submission frozen before the predicate grammar: Apply refuses it whatever
/// this answers, and the block still says what changed. Every submission of the
/// current evaluation contract records `evidenceTimestampInputs`, so the
/// `evidence-input-changed` check answers only for one frozen before that.
///
/// While `rewrites_pending`, a frozen Patch target of a type in
/// `rewritten_types` counts as moved without a read. A submission already
/// frozen under the candidate's revision is checked for a target of those
/// types only: Apply answers for any other edit.
fn submission_block_detail_sql(
    first: usize,
    stored_tables: &BTreeMap<String, String>,
    rewritten_types: &[String],
    rewrites_pending: bool,
) -> String {
    let [block, resubmit, archived, replaced_digest, replaced_activation, shapes, ceiling, authorities, inputs, fields, review_pin, context, promotions, evidence]: [String; SUBMISSION_CHECK_PARAMETERS] =
        std::array::from_fn(|index| format!("${}", first + index));
    let ledger_row = crate::generated_ddl::ledger_row_sql("p", "s.action_revision");
    let moved = |(entity, table): (&String, &String)| {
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
    };
    let any = |conditions: Vec<String>| {
        if conditions.is_empty() {
            "FALSE".to_owned()
        } else {
            conditions.join(" OR ")
        }
    };
    let rewritten_targets = if rewrites_pending && !rewritten_types.is_empty() {
        format!(
            "EXISTS (
              SELECT 1 FROM registry_internal.registry_proposal_targets t
               WHERE t.action_id=p.action_id AND t.proposal_id=p.proposal_id
                 AND t.submission_version=p.submission_version
                 AND t.target_entity_id IN ({}) AND t.operation='patch')",
            rewritten_types
                .iter()
                .map(|entity| crate::generated_ddl::quote_literal(entity))
                .collect::<Vec<_>>()
                .join(",")
        )
    } else {
        any(stored_tables
            .iter()
            .filter(|(entity, _)| rewritten_types.contains(entity))
            .map(moved)
            .collect())
    };
    let moved_targets = any(stored_tables
        .iter()
        .map(moved)
        .chain([rewritten_targets.clone()])
        .collect());
    let review_pin_differs = review_pin_differs_sql(&review_pin);
    let review_context_differs = review_context_differs_sql(&context);
    let evaluation_retired = evaluation_retired_sql();
    let evidence_differs = evidence_differs_sql(&evidence);
    let readable = |entity: &str, field: &str| {
        format!(
            "COALESCE({ceiling}::jsonb->'read'->({entity})='true'::jsonb
                OR {ceiling}::jsonb->'read'->({entity}) ? ({field}),false)"
        )
    };
    let selector_field = readable("t->>'entityId'", "sel.value->>'field'");
    format!(
        "CASE
          WHEN s.action_revision=$2::text
            THEN CASE WHEN {evaluation_retired} THEN 'evaluation-contract-retired'
                      WHEN {review_context_differs} THEN 'review-context-changed'
                      WHEN s.blocked_reason IS NULL AND ({rewritten_targets})
                        THEN 'target-changed' END
          WHEN {block}::text IS NOT NULL THEN {block}::text
          WHEN s.action_revision=ANY({resubmit}::text[]) THEN 'statement-resubmit'
          WHEN p.erased_at IS NOT NULL OR NOT (s.action_revision={archived}::text OR EXISTS (
              SELECT 1 FROM registry_internal.registry_proposal_activation_compatibility c
               WHERE {ledger_row}
                 AND c.candidate_package_digest={replaced_digest}::text
                 AND c.activation_id={replaced_activation}::uuid))
            THEN 'not-carried-forward'
          WHEN {evaluation_retired} THEN 'evaluation-contract-retired'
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
               WHERE COALESCE(ev->'whenInputIds' ?| {inputs}::text[],false)
                  OR EXISTS (
                    SELECT 1 FROM jsonb_array_elements(COALESCE(ev->'requires','[]'::jsonb)) r
                     WHERE r->'expected'->>'kind'='from-input'
                       AND r->'expected'->>'input'=ANY({inputs}::text[])))
            THEN 'evidence-input-changed'
          WHEN {evidence_differs} THEN 'evidence-changed'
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
          WHEN s.blocked_reason IS NULL AND ({moved_targets}) THEN 'target-changed'
          ELSE NULL
        END"
    )
}

/// Whether the checks read the records a frozen Patch targets, which
/// `target-changed` needs. Record tables force row-level security on the
/// migration role, and lifting that force locks them, so only a transaction
/// that lifted it for [`SubmissionChecks::tables`] reads them: activation and
/// the guard `apply` runs under the registry lock. `bregctl plan`, which runs
/// on a live registry, leaves that check out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecordReads {
    Included,
    LeftOut,
}

impl SubmissionChecks {
    /// The checks with `target-changed` only when `reads` includes it.
    pub(crate) fn reading(mut self, reads: RecordReads) -> Self {
        if reads == RecordReads::LeftOut {
            self.stored_tables.clear();
        }
        self
    }

    /// The checks counting a frozen Patch target of a type in `types` as
    /// moved, for a check that runs before the reviewed migrations rewrite
    /// those types.
    pub(crate) fn assuming_rewritten(mut self, types: &BTreeSet<String>) -> Self {
        self.rewrites_pending = true;
        self.rewritten_by(types)
    }

    /// The checks after the reviewed migrations, which rewrite `types`.
    pub(crate) fn rewritten_by(mut self, types: &BTreeSet<String>) -> Self {
        self.rewritten_types = types.iter().cloned().collect();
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
        submission_block_detail_sql(
            first,
            &self.stored_tables,
            &self.rewritten_types,
            self.rewrites_pending,
        )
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
            &self.evidence_terms,
        ]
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
        for code in [
            CompiledRegistryChangeCode::FieldAddedOptional,
            CompiledRegistryChangeCode::FieldRequiredWhenAdded,
            CompiledRegistryChangeCode::FieldAllowedWhenRemoved,
        ] {
            assert!(changes_record_shape(code), "{code:?}");
        }
    }
}
