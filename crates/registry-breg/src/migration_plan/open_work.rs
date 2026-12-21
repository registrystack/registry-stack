// SPDX-License-Identifier: Apache-2.0
//! What a successor does with the open Proposals on an Action whose
//! authority over submitted work changes.
//!
//! A frozen submission keeps its inputs, inspected effects, target revisions
//! and the commit guards, commit evidence rules, review requirement,
//! identifier allocation timing and application policy it was submitted with.
//! A successor that changes any of these says in its migration's `openWork`
//! whether open Proposals continue under the rules they were submitted
//! with or must be submitted again under the new rule.
//! Grants, retention, hooks, submit guards, review context, messages and
//! display always come from the current package, and a Plan or input change
//! never reinterprets frozen work, so open Proposals continue across those
//! with no statement.
//!
//! The classification is pure. It reads the change list the package
//! comparison already produced and refines only `action-changed` by
//! comparing the two compiled Actions.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{OpenWorkMode, OpenWorkStatement};
use crate::contract::FieldTypeSource;
use crate::model::{
    CompiledAction, CompiledActionExecution, CompiledAttachmentPromotion, CompiledProposalReview,
};
use crate::package::{
    CompiledRegistryChange, CompiledRegistryChangeCode, CompiledRegistryMigrationBaseline,
};
use crate::CompiledRegistry;

/// The remedy every missing statement names.
pub const OPEN_WORK_REMEDY: &str = "state `openWork: continue` to keep open Proposals and decide them under the rules they were submitted with, or `openWork: resubmit` to block them, so they are submitted again under the new rule";

/// What one change code means for the open Proposals of the predecessor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenWorkCodeBucket {
    /// The change never alters what decides submitted work: grants, Record
    /// schema and disclosure are read from the current package, and the
    /// frozen target snapshot fences Record changes. A removed Action is
    /// here because activation refuses the removal while any Proposal on it
    /// is open.
    Carries,
    /// An Action changed; which of its parts changed decides.
    ActionParts,
    /// A Record type is gone, so an Action whose stored input targets name
    /// it can only resubmit.
    RecordTypeRemoved,
}

/// The bucket of every change code. The match names each code, so a new
/// code does not compile until someone decides its bucket.
pub fn open_work_code_bucket(code: CompiledRegistryChangeCode) -> OpenWorkCodeBucket {
    use CompiledRegistryChangeCode as Code;
    use OpenWorkCodeBucket as Bucket;
    match code {
        Code::ActionChanged => Bucket::ActionParts,
        Code::EntityRemoved => Bucket::RecordTypeRemoved,
        Code::RegistryIdentityChanged
        | Code::RegistryVersionChanged
        | Code::RecordTimerStoreAdded
        | Code::EntityAdded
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
        | Code::FieldLookupChanged
        | Code::FieldClassificationChanged
        | Code::FieldTemporalRoleChanged
        | Code::DerivedRelationAdded
        | Code::DerivedRelationRemoved
        | Code::DerivedRelationChanged
        | Code::ReferenceTargetChanged
        | Code::ConstraintAdded
        | Code::ConstraintRemoved
        | Code::ConstraintChanged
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
        | Code::ExternalViewsChanged => Bucket::Carries,
    }
}

/// One change to a Proposal Action that needs a statement.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum OpenWorkChange {
    CommitGuards,
    CommitEvidence,
    Review,
    Application,
    /// A frozen create holds either an issued number or an instruction to
    /// allocate one. Switching between them requires a new submission.
    IdentifierAllocation,
    /// The Action moves between manual and automatic application. A
    /// submission was accepted for one way of applying, so none continues.
    ApplicationMode,
    /// Another member of the compiled Action, named by its path. Members the
    /// classification does not name need a statement, so a new member fails
    /// safe.
    Other(String),
    TargetRecordTypeRemoved(String),
    /// A reference input, named by its id, points at another Record type or
    /// is gone. Frozen work keeps the Record it names, so this needs no
    /// statement; `resubmit` ends it when no grant names that type.
    ReferenceInputMoved(String),
}

impl OpenWorkChange {
    /// Whether the migration must state what happens to open Proposals.
    pub fn needs_statement(&self) -> bool {
        !matches!(self, Self::ReferenceInputMoved(_))
    }

    /// Whether open Proposals can continue across this change.
    pub fn allows_continue(&self) -> bool {
        !matches!(
            self,
            Self::ApplicationMode | Self::IdentifierAllocation | Self::TargetRecordTypeRemoved(_)
        )
    }

    /// The change, in a phrase a refusal can name.
    pub fn describe(&self) -> String {
        match self {
            Self::CommitGuards => "its commit guards changed".to_owned(),
            Self::CommitEvidence => "its commit evidence rules changed".to_owned(),
            Self::Review => "its review requirement changed".to_owned(),
            Self::Application => "its application policy changed".to_owned(),
            Self::IdentifierAllocation => {
                "its `allocateIdentifiers` setting switches between Submit and Apply".to_owned()
            }
            Self::ApplicationMode => {
                "it switches between manual and automatic application".to_owned()
            }
            Self::Other(member) => format!("its `{member}` changed"),
            Self::TargetRecordTypeRemoved(record_type) => {
                format!("its input targets name Record type `{record_type}`, which is removed")
            }
            Self::ReferenceInputMoved(input) => {
                format!("its reference input `{input}` points at another Record type or is removed")
            }
        }
    }
}

/// Why a statement, or its absence, is refused for one Action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OpenWorkRefusal {
    /// A change needs a statement and none was given.
    StatementRequired { changes: Vec<OpenWorkChange> },
    /// The statement would continue some or all submissions across a change
    /// nothing can continue across.
    ContinueRefused { change: OpenWorkChange },
    /// A statement names an Action with no change that needs one.
    StatementUnused,
}

impl OpenWorkRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::StatementRequired { .. } => "breg.migration.open-work-statement-required",
            Self::ContinueRefused { .. } => "breg.migration.open-work-continue-refused",
            Self::StatementUnused => "breg.migration.open-work-statement-unused",
        }
    }

    /// The refusal for `action`, with its remedy.
    pub fn message(&self, action: &str) -> String {
        match self {
            Self::StatementRequired { changes } => {
                let changes = changes
                    .iter()
                    .map(OpenWorkChange::describe)
                    .collect::<Vec<_>>()
                    .join("; ");
                let remedy = if changes_allow_continue(self) {
                    OPEN_WORK_REMEDY.to_owned()
                } else {
                    "state `openWork: resubmit` to block them; nothing can continue them".to_owned()
                };
                format!(
                    "Proposal Action `{action}` needs an `openWork` statement for its open Proposals: {changes}. In the reviewed migration that covers the change, {remedy}"
                )
            }
            Self::ContinueRefused { change: OpenWorkChange::IdentifierAllocation } => format!(
                "Proposal Action `{action}` changes `allocateIdentifiers`. Set its `openWork` mode to `resubmit` without `revisions` so every submission goes through the new rule and any required review"
            ),
            Self::ContinueRefused { change } => format!(
                "Proposal Action `{action}` cannot continue its open Proposals: {}. State `openWork: resubmit` for it in the reviewed migration",
                change.describe()
            ),
            Self::StatementUnused => format!(
                "the `openWork` statement for Action `{action}` is unused: the successor makes no change to that Proposal Action that needs one, or has no such Proposal Action. Remove the statement"
            ),
        }
    }
}

fn changes_allow_continue(refusal: &OpenWorkRefusal) -> bool {
    match refusal {
        OpenWorkRefusal::StatementRequired { changes } => {
            changes.iter().all(OpenWorkChange::allows_continue)
        }
        _ => true,
    }
}

/// What activation does with the open Proposals on one Action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OpenWorkDecision {
    /// Only Plan, input, message, display or carried-grant parts changed.
    NoStatementNeeded,
    /// Keep open Proposals and decide them under the rules they were
    /// submitted with.
    Continue,
    /// Block open Proposals, so they are submitted again under the new rule:
    /// those frozen with one of `revisions`, or every one when absent.
    Resubmit {
        revisions: Option<Vec<String>>,
    },
    /// The review authority the predecessor froze submissions with is absent
    /// from the candidate. Activation blocks while such submissions are open,
    /// whatever the statement says.
    BlockReviewAuthorityAbsent {
        authority: String,
    },
    Refused(OpenWorkRefusal),
}

/// The authoring warning for an Action whose predecessor review authority
/// the candidate no longer declares. Authoring sees only the predecessor's
/// authority, so activation decides on the submissions actually frozen.
pub fn review_authority_absent_warning(
    action: &str,
    authority: &str,
) -> registry_platform_yaml::Diagnostic {
    registry_platform_yaml::Diagnostic::warning(
        "breg.migration.open-work-review-authority-absent",
        "",
        format!(
            "Proposal Action `{action}` froze submissions with review authority `{authority}`, which the successor no longer declares; activation blocks while such Proposals are open, whatever `openWork` says"
        ),
        "Keep the review authority declared until its open Proposals are decided, or end them before activation.",
    )
}

/// Classify every predecessor Proposal Action the change list touches, and
/// every Action a statement names. Actions absent from the result have no
/// change and no statement, or are no longer Proposal Actions: activation
/// refuses a candidate that drops one while any Proposal on it is open, so
/// there is nothing to state.
pub fn classify_open_work(
    prior: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistry,
    changes: &[CompiledRegistryChange],
    statements: &[OpenWorkStatement],
) -> BTreeMap<String, OpenWorkDecision> {
    let candidate_proposals = candidate
        .actions()
        .actions
        .iter()
        .filter(|action| action.execution.is_proposal())
        .map(|action| (action.id.as_str(), action))
        .collect::<BTreeMap<_, _>>();
    let prior_proposals = prior
        .actions
        .actions
        .iter()
        .filter(|action| action.execution.is_proposal())
        .filter_map(|before| {
            let after = candidate_proposals.get(before.id.as_str())?;
            Some((before.id.as_str(), (before, *after)))
        })
        .collect::<BTreeMap<_, _>>();

    let mut touched = BTreeMap::<&str, BTreeSet<OpenWorkChange>>::new();
    for change in changes {
        match open_work_code_bucket(change.code) {
            OpenWorkCodeBucket::Carries => {}
            OpenWorkCodeBucket::ActionParts => {
                let Some((id, (before, after))) = change
                    .target
                    .member_id
                    .as_deref()
                    .and_then(|id| prior_proposals.get_key_value(id))
                else {
                    continue;
                };
                touched
                    .entry(id)
                    .or_default()
                    .extend(open_work_changes(before, after));
            }
            OpenWorkCodeBucket::RecordTypeRemoved => {
                let Some(record_type) = change.target.record_type_id.as_deref() else {
                    continue;
                };
                for (id, (before, _)) in &prior_proposals {
                    if stored_target_record_types(before).contains(record_type) {
                        touched.entry(id).or_default().insert(
                            OpenWorkChange::TargetRecordTypeRemoved(record_type.to_owned()),
                        );
                    }
                }
            }
        }
    }

    let candidate_authorities = candidate
        .review_authorities()
        .iter()
        .map(|authority| authority.id.as_str())
        .collect::<BTreeSet<_>>();
    let stated = statements
        .iter()
        .map(|statement| (statement.action.as_str(), statement))
        .collect::<BTreeMap<_, _>>();
    let mut actions = touched.keys().copied().collect::<BTreeSet<_>>();
    actions.extend(stated.keys().copied());
    actions.extend(prior_proposals.iter().filter_map(|(id, (before, _))| {
        absent_authority(before, &candidate_authorities).map(|_| *id)
    }));

    actions
        .into_iter()
        .map(|id| {
            let parts = touched.remove(id).unwrap_or_default();
            let decision = decide_open_work(&parts, stated.get(id).copied());
            // A carried submission can name a different authority from the
            // predecessor's. Its timing still requires a full resubmission.
            if parts.contains(&OpenWorkChange::IdentifierAllocation)
                && matches!(decision, OpenWorkDecision::Refused(_))
            {
                return (id.to_owned(), decision);
            }
            let decision = match prior_proposals
                .get(id)
                .and_then(|(before, _)| absent_authority(before, &candidate_authorities))
            {
                Some(authority) => OpenWorkDecision::BlockReviewAuthorityAbsent {
                    authority: authority.to_owned(),
                },
                None => decision,
            };
            (id.to_owned(), decision)
        })
        .collect()
}

/// The decision for one Action from its [`open_work_changes`] and the
/// statement its reviewed migration makes, if any (see
/// [`super::ValidatedReviewedMigrationPlan::open_work_for`]). The unchosen
/// draft placeholder states nothing. A review authority the candidate no
/// longer declares blocks whatever this returns; [`classify_open_work`]
/// checks it from the predecessor, activation from the frozen submissions.
pub fn decide_open_work(
    parts: &BTreeSet<OpenWorkChange>,
    statement: Option<&OpenWorkStatement>,
) -> OpenWorkDecision {
    let resubmits = !parts.is_empty()
        && statement.is_some_and(|statement| statement.mode == OpenWorkMode::Resubmit);
    if !resubmits && !parts.iter().any(OpenWorkChange::needs_statement) {
        return match statement {
            Some(_) => OpenWorkDecision::Refused(OpenWorkRefusal::StatementUnused),
            None => OpenWorkDecision::NoStatementNeeded,
        };
    }
    match statement.map(|statement| statement.mode) {
        Some(OpenWorkMode::Continue) => match parts.iter().find(|change| !change.allows_continue())
        {
            Some(change) => OpenWorkDecision::Refused(OpenWorkRefusal::ContinueRefused {
                change: change.clone(),
            }),
            None => OpenWorkDecision::Continue,
        },
        Some(OpenWorkMode::Resubmit)
            if parts.contains(&OpenWorkChange::IdentifierAllocation)
                && statement.is_some_and(|statement| statement.revisions.is_some()) =>
        {
            OpenWorkDecision::Refused(OpenWorkRefusal::ContinueRefused {
                change: OpenWorkChange::IdentifierAllocation,
            })
        }
        Some(OpenWorkMode::Resubmit) => OpenWorkDecision::Resubmit {
            revisions: statement.and_then(|statement| statement.revisions.clone()),
        },
        // The draft placeholder states nothing yet.
        Some(OpenWorkMode::ChooseContinueOrResubmit) | None => {
            OpenWorkDecision::Refused(OpenWorkRefusal::StatementRequired {
                changes: parts
                    .iter()
                    .filter(|change| change.needs_statement())
                    .cloned()
                    .collect(),
            })
        }
    }
}

fn absent_authority<'a>(
    action: &'a CompiledAction,
    candidate_authorities: &BTreeSet<&str>,
) -> Option<&'a str> {
    match &action.execution {
        CompiledActionExecution::Proposal { proposal } => match &proposal.review {
            CompiledProposalReview::Required { authority, .. }
                if !candidate_authorities.contains(authority.as_str()) =>
            {
                Some(authority.as_str())
            }
            _ => None,
        },
        CompiledActionExecution::Immediate => None,
    }
}

/// The Record type a reference input names.
fn reference_target(input: &crate::model::CompiledActionInput) -> Option<&str> {
    match &input.field_type {
        FieldTypeSource::Reference { target, .. } => Some(target.as_str()),
        _ => None,
    }
}

/// The Record types a frozen submission's stored inputs and targets name.
fn stored_target_record_types(action: &CompiledAction) -> BTreeSet<&str> {
    let mut record_types = action
        .inputs
        .iter()
        .filter_map(reference_target)
        .collect::<BTreeSet<_>>();
    record_types.extend(
        action
            .target_uses
            .iter()
            .map(|use_| use_.entity_id.as_str()),
    );
    record_types
}

/// The changes from a predecessor Action to its candidate that need or allow
/// an `openWork` statement ([`OpenWorkChange::needs_statement`]). Always empty
/// unless both run as Proposals: an Immediate predecessor has no Proposals,
/// and activation refuses to leave Proposal mode while one is open. A Record
/// type the Action's stored inputs or targets name being removed is found from
/// the package change list by [`classify_open_work`], not here.
pub fn open_work_changes(
    before: &CompiledAction,
    after: &CompiledAction,
) -> BTreeSet<OpenWorkChange> {
    let mut changes = BTreeSet::new();
    let (
        CompiledActionExecution::Proposal { proposal: prior },
        CompiledActionExecution::Proposal { proposal: next },
    ) = (&before.execution, &after.execution)
    else {
        return changes;
    };
    // A guard compares a read input by its type, so retyping or removing one
    // is a guard change even when the guard itself is unchanged.
    let retyped = changed_inputs(before, after);
    if commit_guards(before) != commit_guards(after)
        || guard_read_inputs(before)
            .iter()
            .any(|input| retyped.contains(input))
    {
        changes.insert(OpenWorkChange::CommitGuards);
    }
    changes.extend(
        before
            .inputs
            .iter()
            .filter(|input| {
                reference_target(input).is_some()
                    && after
                        .inputs
                        .iter()
                        .find(|next| next.id == input.id)
                        .and_then(reference_target)
                        != reference_target(input)
            })
            .map(|input| OpenWorkChange::ReferenceInputMoved(input.id.clone())),
    );
    if commit_evidence(before) != commit_evidence(after) {
        changes.insert(OpenWorkChange::CommitEvidence);
    }
    if prior.review != next.review {
        changes.insert(OpenWorkChange::Review);
    }
    if prior.allocate_identifiers != next.allocate_identifiers {
        changes.insert(OpenWorkChange::IdentifierAllocation);
    }
    if application_mode_switches(prior, next) {
        changes.insert(OpenWorkChange::ApplicationMode);
    } else if application(prior) != application(next) {
        changes.insert(OpenWorkChange::Application);
    }
    changes.extend(
        unnamed_members(before, after)
            .into_iter()
            .map(OpenWorkChange::Other),
    );
    changes
}

/// The inputs a commit guard or a commit evidence rule reads.
fn guard_read_inputs(action: &CompiledAction) -> BTreeSet<String> {
    let guards = action
        .requires
        .iter()
        .flat_map(|guard| std::iter::once(guard.input.clone()).chain(guard.referenced_inputs()));
    let selectors = action
        .commit_evidence
        .iter()
        .flat_map(|rule| rule.subjects.values())
        .flat_map(|subject| subject.selectors.values())
        .map(|selector| match selector {
            crate::model::CompiledCommitEvidenceSelector::Input { input }
            | crate::model::CompiledCommitEvidenceSelector::TargetField { input, .. } => {
                input.clone()
            }
        });
    guards
        .chain(selectors)
        .chain(
            crate::model::CompiledCommitEvidence::requirement_inputs(&action.commit_evidence)
                .into_iter()
                .map(str::to_owned),
        )
        .collect()
}

/// The inputs of `before` whose type differs in `after`, or that `after`
/// no longer declares.
pub(crate) fn changed_inputs(before: &CompiledAction, after: &CompiledAction) -> Vec<String> {
    before
        .inputs
        .iter()
        .filter(|input| {
            after
                .inputs
                .iter()
                .find(|next| next.id == input.id)
                .is_none_or(|next| next.field_type != input.field_type)
        })
        .map(|input| input.id.clone())
        .collect()
}

/// The Proposal slots with a promotion in `before` or `after` that the other
/// does not hold, whatever member differs.
pub(crate) fn changed_promotions(before: &CompiledAction, after: &CompiledAction) -> Vec<String> {
    let promotions = |action: &CompiledAction| match &action.execution {
        CompiledActionExecution::Proposal { proposal } => proposal.promotions.clone(),
        CompiledActionExecution::Immediate => Vec::new(),
    };
    let (before, after) = (promotions(before), promotions(after));
    let only_in = |held: &[CompiledAttachmentPromotion], other: &[CompiledAttachmentPromotion]| {
        held.iter()
            .filter(|promotion| !other.contains(promotion))
            .map(|promotion| promotion.from_attachment.clone())
            .collect::<BTreeSet<_>>()
    };
    let mut changed = only_in(&before, &after);
    changed.extend(only_in(&after, &before));
    changed.into_iter().collect()
}

fn commit_guards(action: &CompiledAction) -> Vec<crate::model::CompiledCommitGuard> {
    let mut guards = action.requires.clone();
    for guard in &mut guards {
        guard.label = None;
    }
    guards
}

/// Commit evidence rules, compared by capability identifier and contract
/// fingerprint with their subjects and `when` predicate contract.
fn commit_evidence(action: &CompiledAction) -> Vec<Value> {
    action
        .commit_evidence
        .iter()
        .map(|rule| {
            serde_json::json!({
                "capability": rule.capability.id,
                "contractFingerprint": rule.capability.contract_fingerprint,
                "subjects": rule.subjects,
                "when": rule.when,
                "whenOutputTypes": rule.when_output_types,
                "whenInputIds": rule.when_input_ids,
            })
        })
        .collect()
}

/// Whether the Action moves between manual and automatic application.
pub(crate) fn application_mode_switches(
    before: &crate::model::CompiledProposalPolicy,
    after: &crate::model::CompiledProposalPolicy,
) -> bool {
    std::mem::discriminant(&before.application) != std::mem::discriminant(&after.application)
}

/// The application policy: the mode and whether a system executor applies.
/// The executor grant's targets and revisions are derived from what the Plan
/// writes and the guards read, so they move with those and are left out.
fn application(proposal: &crate::model::CompiledProposalPolicy) -> Value {
    serde_json::json!({
        "mode": proposal.application,
        "executor": proposal.system_apply_grant.is_some(),
    })
}

/// The members of `after` that differ from `before` once every member the
/// classification names is set to its predecessor value: the Plan, inputs,
/// messages and display (they never reinterpret frozen work), the grants,
/// retention, hooks, submit guards, review context and attachment slots
/// (always read from the current package), the module, routes and concurrency
/// (no part of a Proposal Action's revision, so open submissions stand under
/// it unchanged), and the parts compared above.
fn unnamed_members(before: &CompiledAction, after: &CompiledAction) -> Vec<String> {
    let mut after = after.clone();
    after.source_module = before.source_module.clone();
    after.route = before.route.clone();
    after.condition_route = before.condition_route.clone();
    after.concurrency = before.concurrency;
    after.handler = before.handler.clone();
    after.effects = before.effects.clone();
    after.result_effects = before.result_effects.clone();
    after.target_uses = before.target_uses.clone();
    after.maximum_targets = before.maximum_targets;
    after.maximum_field_mutations = before.maximum_field_mutations;
    after.maximum_snapshot_bytes = before.maximum_snapshot_bytes;
    after.inputs = before.inputs.clone();
    after.attachments = before.attachments.clone();
    after.display = before.display.clone();
    after.grouping = before.grouping.clone();
    after.definition_revision = before.definition_revision.clone();
    after.permissions = before.permissions.clone();
    after.requires = before.requires.clone();
    after.commit_evidence = before.commit_evidence.clone();
    after.evidence = before.evidence.clone();
    if let (
        CompiledActionExecution::Proposal { proposal: prior },
        CompiledActionExecution::Proposal { proposal: next },
    ) = (&before.execution, &mut after.execution)
    {
        next.messages = prior.messages;
        next.permissions = prior.permissions.clone();
        next.retention = prior.retention;
        next.hooks = prior.hooks.clone();
        next.submit_guards = prior.submit_guards.clone();
        next.review_context = prior.review_context.clone();
        next.attachments = prior.attachments.clone();
        next.additional_forms = prior.additional_forms.clone();
        next.review = prior.review.clone();
        next.application = prior.application.clone();
        next.allocate_identifiers = prior.allocate_identifiers;
        next.system_apply_grant = prior.system_apply_grant.clone();
    }
    let before = serde_json::to_value(before).expect("compiled Action serializes");
    let after = serde_json::to_value(&after).expect("compiled Action serializes");
    let mut members = Vec::new();
    differing_members(&before, &after, "", &mut members);
    members
}

/// The paths of the members that differ, descending into the Proposal
/// policy so a refusal names the member at fault.
fn differing_members(before: &Value, after: &Value, prefix: &str, members: &mut Vec<String>) {
    let empty = serde_json::Map::new();
    let before = before.as_object().unwrap_or(&empty);
    let after = after.as_object().unwrap_or(&empty);
    let keys = before.keys().chain(after.keys()).collect::<BTreeSet<_>>();
    for key in keys {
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
                differing_members(left, right, &path, members);
            }
            _ => members.push(path),
        }
    }
}

#[cfg(test)]
#[path = "open_work/open_work_tests.rs"]
pub(crate) mod tests;
