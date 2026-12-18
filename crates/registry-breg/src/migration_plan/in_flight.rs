// SPDX-License-Identifier: Apache-2.0
//! What a successor does with the open Proposals on an Action whose
//! authority over submitted work changes.
//!
//! A frozen submission keeps its inputs, inspected effects and target
//! revisions, but the commit guards, commit evidence rules, review
//! requirement and application policy that decide it are read from the
//! active package. A successor that changes one of those says, in its
//! reviewed migration, whether open Proposals carry into the new rule or are
//! superseded. Grants, retention, hooks, submit guards, review context,
//! messages and display always come from the current package, and a Plan or
//! input change never reinterprets frozen work, so those carry with no
//! statement.
//!
//! The classification is pure. It reads the change list the package
//! comparison already produced and refines only `action-changed` by
//! comparing the two compiled Actions.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{InFlightMode, InFlightStatement};
use crate::contract::FieldTypeSource;
use crate::model::{CompiledAction, CompiledActionExecution, CompiledProposalReview};
use crate::package::{
    CompiledRegistryChange, CompiledRegistryChangeCode, CompiledRegistryMigrationBaseline,
};
use crate::CompiledRegistry;

/// The remedy every missing statement names.
pub const IN_FLIGHT_REMEDY: &str = "state `inFlight: carry` to keep open Proposals under the new rule, or `inFlight: supersede` to end them with the operator cancel";

/// What one change code means for the open Proposals of the predecessor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InFlightCodeBucket {
    /// The change never alters what decides submitted work: grants, Record
    /// schema and disclosure are read from the current package, and the
    /// frozen target snapshot fences Record changes.
    Carries,
    /// An Action changed; which of its parts changed decides.
    ActionParts,
    /// The Action is gone, so only `supersede` can end its open Proposals.
    ActionRemoved,
    /// A Record type is gone, so an Action whose stored input targets name
    /// it can only supersede.
    RecordTypeRemoved,
}

/// The bucket of every change code. The match names each code, so a new
/// code does not compile until someone decides its bucket.
pub fn in_flight_code_bucket(code: CompiledRegistryChangeCode) -> InFlightCodeBucket {
    use CompiledRegistryChangeCode as Code;
    use InFlightCodeBucket as Bucket;
    match code {
        Code::ActionChanged => Bucket::ActionParts,
        Code::ActionRemoved => Bucket::ActionRemoved,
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
pub enum InFlightChange {
    CommitGuards,
    CommitEvidence,
    Review,
    Application,
    /// Another member of the compiled Action, named by its path. Members the
    /// classification does not name need a statement, so a new member fails
    /// safe.
    Other(String),
    ActionRemoved,
    ProposalModeRemoved,
    TargetRecordTypeRemoved(String),
}

impl InFlightChange {
    /// Whether open Proposals can carry across this change. Nothing carries
    /// to an Action or Record type that no longer exists.
    pub fn allows_carry(&self) -> bool {
        !matches!(
            self,
            Self::ActionRemoved | Self::ProposalModeRemoved | Self::TargetRecordTypeRemoved(_)
        )
    }

    /// The change, in a phrase a refusal can name.
    pub fn describe(&self) -> String {
        match self {
            Self::CommitGuards => "its commit guards changed".to_owned(),
            Self::CommitEvidence => "its commit evidence rules changed".to_owned(),
            Self::Review => "its review requirement changed".to_owned(),
            Self::Application => "its application policy changed".to_owned(),
            Self::Other(member) => format!("its `{member}` changed"),
            Self::ActionRemoved => "the Action is removed".to_owned(),
            Self::ProposalModeRemoved => "the Action no longer runs as a Proposal".to_owned(),
            Self::TargetRecordTypeRemoved(record_type) => {
                format!("its input targets name Record type `{record_type}`, which is removed")
            }
        }
    }
}

/// Why a statement, or its absence, is refused for one Action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InFlightRefusal {
    /// A change needs a statement and none was given.
    StatementRequired { changes: Vec<InFlightChange> },
    /// `carry` was stated across a change nothing can carry to.
    CarryRefused { change: InFlightChange },
    /// A statement names an Action with no change that needs one.
    StatementUnused,
}

impl InFlightRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::StatementRequired { .. } => "breg.migration.in-flight-statement-required",
            Self::CarryRefused { .. } => "breg.migration.in-flight-carry-refused",
            Self::StatementUnused => "breg.migration.in-flight-statement-unused",
        }
    }

    /// The refusal for `action`, with its remedy.
    pub fn message(&self, action: &str) -> String {
        match self {
            Self::StatementRequired { changes } => {
                let changes = changes
                    .iter()
                    .map(InFlightChange::describe)
                    .collect::<Vec<_>>()
                    .join("; ");
                let remedy = if changes_allow_carry(self) {
                    IN_FLIGHT_REMEDY.to_owned()
                } else {
                    "state `inFlight: supersede` to end them with the operator cancel; nothing can carry them".to_owned()
                };
                format!(
                    "Proposal Action `{action}` needs an `inFlight` statement for its open Proposals: {changes}. In the reviewed migration that covers the change, {remedy}"
                )
            }
            Self::CarryRefused { change } => format!(
                "Proposal Action `{action}` cannot carry its open Proposals: {}. State `inFlight: supersede` for it in the reviewed migration",
                change.describe()
            ),
            Self::StatementUnused => format!(
                "the `inFlight` statement for Action `{action}` is unused: the successor makes no change to that Proposal Action that needs one. Remove the statement"
            ),
        }
    }
}

fn changes_allow_carry(refusal: &InFlightRefusal) -> bool {
    match refusal {
        InFlightRefusal::StatementRequired { changes } => {
            changes.iter().all(InFlightChange::allows_carry)
        }
        _ => true,
    }
}

/// What activation does with the open Proposals on one Action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InFlightDecision {
    /// Only Plan, input, message, display or carried-grant parts changed.
    NoStatementNeeded,
    Carry,
    /// End open Proposals with the operator cancel: those frozen with one of
    /// `revisions`, or every one when absent.
    Supersede {
        revisions: Option<Vec<String>>,
    },
    /// The review authority the predecessor froze submissions with is absent
    /// from the candidate. Activation blocks while such submissions are open,
    /// whatever the statement says.
    BlockReviewAuthorityAbsent {
        authority: String,
    },
    Refused(InFlightRefusal),
}

/// The authoring warning for an Action whose predecessor review authority
/// the candidate no longer declares. Authoring sees only the predecessor's
/// authority, so activation decides on the submissions actually frozen.
pub fn review_authority_absent_warning(
    action: &str,
    authority: &str,
) -> registry_platform_yaml::Diagnostic {
    registry_platform_yaml::Diagnostic::warning(
        "breg.migration.in-flight-review-authority-absent",
        "",
        format!(
            "Proposal Action `{action}` froze submissions with review authority `{authority}`, which the successor no longer declares; activation blocks while such Proposals are open, whatever `inFlight` says"
        ),
        "Keep the review authority declared until its open Proposals are decided, or end them before activation.",
    )
}

/// Classify every predecessor Proposal Action the change list touches, and
/// every Action a statement names. Actions absent from the result have no
/// change and no statement.
pub fn classify_in_flight(
    prior: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistry,
    changes: &[CompiledRegistryChange],
    statements: &[InFlightStatement],
) -> BTreeMap<String, InFlightDecision> {
    let prior_proposals = prior
        .actions
        .actions
        .iter()
        .filter(|action| action.execution.is_proposal())
        .map(|action| (action.id.as_str(), action))
        .collect::<BTreeMap<_, _>>();
    let candidate_actions = candidate
        .actions()
        .actions
        .iter()
        .map(|action| (action.id.as_str(), action))
        .collect::<BTreeMap<_, _>>();

    let mut touched = BTreeMap::<&str, BTreeSet<InFlightChange>>::new();
    for change in changes {
        match in_flight_code_bucket(change.code) {
            InFlightCodeBucket::Carries => {}
            InFlightCodeBucket::ActionParts | InFlightCodeBucket::ActionRemoved => {
                let Some((id, before)) = change
                    .target
                    .member_id
                    .as_deref()
                    .and_then(|id| prior_proposals.get_key_value(id))
                else {
                    continue;
                };
                let parts = touched.entry(id).or_default();
                match candidate_actions.get(id) {
                    None => {
                        parts.insert(InFlightChange::ActionRemoved);
                    }
                    Some(after) => parts.extend(action_changes(before, after)),
                }
            }
            InFlightCodeBucket::RecordTypeRemoved => {
                let Some(record_type) = change.target.record_type_id.as_deref() else {
                    continue;
                };
                for (id, before) in &prior_proposals {
                    if stored_target_record_types(before).contains(record_type) {
                        touched.entry(id).or_default().insert(
                            InFlightChange::TargetRecordTypeRemoved(record_type.to_owned()),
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
    actions.extend(
        prior_proposals.iter().filter_map(|(id, action)| {
            absent_authority(action, &candidate_authorities).map(|_| *id)
        }),
    );

    actions
        .into_iter()
        .map(|id| {
            let parts = touched.remove(id).unwrap_or_default();
            let decision = match prior_proposals
                .get(id)
                .and_then(|action| absent_authority(action, &candidate_authorities))
            {
                Some(authority) => InFlightDecision::BlockReviewAuthorityAbsent {
                    authority: authority.to_owned(),
                },
                None => decide(&parts, stated.get(id).copied()),
            };
            (id.to_owned(), decision)
        })
        .collect()
}

fn decide(
    parts: &BTreeSet<InFlightChange>,
    statement: Option<&InFlightStatement>,
) -> InFlightDecision {
    if parts.is_empty() {
        return match statement {
            Some(_) => InFlightDecision::Refused(InFlightRefusal::StatementUnused),
            None => InFlightDecision::NoStatementNeeded,
        };
    }
    match statement.map(|statement| statement.mode) {
        Some(InFlightMode::Carry) => match parts.iter().find(|change| !change.allows_carry()) {
            Some(change) => InFlightDecision::Refused(InFlightRefusal::CarryRefused {
                change: change.clone(),
            }),
            None => InFlightDecision::Carry,
        },
        Some(InFlightMode::Supersede) => InFlightDecision::Supersede {
            revisions: statement.and_then(|statement| statement.revisions.clone()),
        },
        // The draft placeholder states nothing yet.
        Some(InFlightMode::ChooseCarryOrSupersede) | None => {
            InFlightDecision::Refused(InFlightRefusal::StatementRequired {
                changes: parts.iter().cloned().collect(),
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

/// The Record types a frozen submission's stored inputs and targets name.
fn stored_target_record_types(action: &CompiledAction) -> BTreeSet<&str> {
    let mut record_types = action
        .inputs
        .iter()
        .filter_map(|input| match &input.field_type {
            FieldTypeSource::Reference { target, .. } => Some(target.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    record_types.extend(
        action
            .target_uses
            .iter()
            .map(|use_| use_.entity_id.as_str()),
    );
    record_types
}

/// The changes between two compiled forms of one predecessor Proposal Action
/// that need a statement.
fn action_changes(before: &CompiledAction, after: &CompiledAction) -> BTreeSet<InFlightChange> {
    let mut changes = BTreeSet::new();
    let (
        CompiledActionExecution::Proposal { proposal: prior },
        CompiledActionExecution::Proposal { proposal: next },
    ) = (&before.execution, &after.execution)
    else {
        changes.insert(InFlightChange::ProposalModeRemoved);
        return changes;
    };
    if commit_guards(before) != commit_guards(after) {
        changes.insert(InFlightChange::CommitGuards);
    }
    if commit_evidence(before) != commit_evidence(after) {
        changes.insert(InFlightChange::CommitEvidence);
    }
    if prior.review != next.review {
        changes.insert(InFlightChange::Review);
    }
    if application(prior) != application(next) {
        changes.insert(InFlightChange::Application);
    }
    if evidence(before) != evidence(after) {
        changes.insert(InFlightChange::Other("evidence".to_owned()));
    }
    changes.extend(
        unnamed_members(before, after)
            .into_iter()
            .map(InFlightChange::Other),
    );
    changes
}

fn commit_guards(action: &CompiledAction) -> Vec<crate::model::CompiledCommitGuard> {
    let mut guards = action.requires.clone();
    for guard in &mut guards {
        guard.label = None;
    }
    guards
}

/// Commit evidence rules, compared by capability identifier and contract
/// fingerprint with their subjects and requirements.
fn commit_evidence(action: &CompiledAction) -> Vec<Value> {
    action
        .commit_evidence
        .iter()
        .map(|rule| {
            serde_json::json!({
                "capability": rule.capability.id,
                "contractFingerprint": rule.capability.contract_fingerprint,
                "subjects": rule.subjects,
                "requires": rule.requires,
            })
        })
        .collect()
}

fn evidence(action: &CompiledAction) -> Vec<(&str, &str)> {
    action
        .evidence
        .iter()
        .map(|capability| {
            (
                capability.id.as_str(),
                capability.contract_fingerprint.as_str(),
            )
        })
        .collect()
}

fn application(proposal: &crate::model::CompiledProposalPolicy) -> Value {
    let mut grant = proposal.system_apply_grant.clone();
    if let Some(grant) = &mut grant {
        grant.revision.clear();
        grant.action_revision.clear();
    }
    serde_json::json!({ "mode": proposal.application, "executor": grant })
}

/// The members of `after` that differ from `before` once every member the
/// classification names is set to its predecessor value: the Plan, inputs,
/// messages and display (they never reinterpret frozen work), the grants,
/// retention, hooks, submit guards, review context and attachment slots
/// (always read from the current package), and the parts compared above.
fn unnamed_members(before: &CompiledAction, after: &CompiledAction) -> Vec<String> {
    let mut after = after.clone();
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
mod tests;
