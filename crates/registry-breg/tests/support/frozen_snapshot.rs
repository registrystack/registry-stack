//! Frozen Proposal snapshots built by the product's own types and serialized
//! as Submit stores them in `registry_proposal_submissions.snapshot`, so a
//! query over stored snapshots is tested against the keys the product writes.

use std::collections::BTreeMap;

use registry_breg::contract::Operation;
use registry_breg::model::{CompiledCommitGuard, CompiledProposalReview};
use registry_breg::proposal_workflow::{
    ContractFingerprint, EffectId, EntityId, FieldId, FieldValue, FrozenApplicationPreconditions,
    FrozenGuardTargetSnapshot, FrozenPlannerKind, FrozenPlanningBinding, PackageFingerprint,
    PreparedEffect, PreparedFieldChange, PreparedProposal, PreparedTarget, ProposalKey,
    ProposalWorkflow, RecordId, RecordRevision, StateRevision, TrustedActorRef, TrustedTimestamp,
    TrustedTransitionContext,
};
use registry_platform_canonical_json::canonicalize_json;
use serde_json::{json, Value};
use uuid::Uuid;

/// The record a frozen effect writes.
pub enum FrozenWrite {
    /// A Create of a record reserved at Submit.
    Create { record: Uuid },
    /// A Patch of an existing record at the revision it was read at.
    Patch { record: Uuid, base_revision: i64 },
}

/// One frozen effect that sets one field.
pub struct FrozenEffect<'a> {
    pub entity: &'a str,
    pub write: FrozenWrite,
    pub field: &'a str,
    /// The value before a Patch; `None` is a field the record did not hold.
    pub before: Option<Value>,
    pub after: Value,
}

/// One commit guard target with the field value Submit read for it.
pub struct FrozenGuard<'a> {
    pub entity: &'a str,
    pub record: Uuid,
    pub field: &'a str,
    pub value: Value,
}

/// The stored snapshot of a submitted Proposal with one effect and, when
/// given, one commit guard target.
pub fn frozen_snapshot(
    originating_package: &str,
    effect: FrozenEffect<'_>,
    guard: Option<FrozenGuard<'_>>,
) -> Value {
    let entity = EntityId::new(effect.entity).expect("entity id");
    let (operation, target, before) = match effect.write {
        FrozenWrite::Create { record } => (
            Operation::Create,
            PreparedTarget::reserved_create(entity, record_id(record)),
            FieldValue::Missing,
        ),
        FrozenWrite::Patch {
            record,
            base_revision,
        } => (
            Operation::Patch,
            PreparedTarget::existing(entity, record_id(record), revision(base_revision)),
            effect
                .before
                .map_or(FieldValue::Missing, FieldValue::present),
        ),
    };
    let effect = PreparedEffect::new(
        EffectId::new("frozen-effect").expect("effect id"),
        operation,
        target,
        vec![PreparedFieldChange::set(
            FieldId::new(effect.field).expect("field id"),
            before,
            effect.after,
        )
        .expect("field change")],
    )
    .expect("effect");
    let snapshot_bytes = canonicalize_json(
        &serde_json::to_value(std::slice::from_ref(&effect)).expect("effect serializes"),
    )
    .expect("effect canonicalizes")
    .len();
    let mut proposal = PreparedProposal::new_with_binding(
        revision(1),
        ContractFingerprint::new(format!("sha256:{}", "7".repeat(64)))
            .expect("contract fingerprint"),
        PackageFingerprint::new(originating_package).expect("package fingerprint"),
        CompiledProposalReview::None,
        FrozenPlanningBinding::new(
            FrozenPlannerKind::Declarative,
            "registry.action-plan/v1",
            None,
        )
        .expect("planning binding"),
        vec![effect],
        snapshot_bytes,
    )
    .expect("proposal");
    if let Some(guard) = guard {
        proposal = proposal
            .with_application_preconditions(preconditions(guard))
            .expect("application preconditions");
    }
    let workflow = ProposalWorkflow::new_draft(
        ProposalKey::new(
            EntityId::new("frozen-request").expect("request entity"),
            record_id(Uuid::from_u128(0xF0)),
        ),
        TrustedActorRef::from_verified_context("submitter").expect("owner"),
        StateRevision::new(1).expect("state revision"),
    );
    let submitted = workflow
        .submit(
            TrustedTransitionContext::from_verified_context(
                TrustedActorRef::from_verified_context("submitter").expect("actor"),
                TrustedTimestamp::from_server_clock("2026-01-01T00:00:00Z").expect("timestamp"),
            ),
            proposal,
        )
        .expect("the Proposal submits")
        .into_workflow();
    serde_json::to_value(submitted.current_proposal().expect("a frozen submission"))
        .expect("the snapshot serializes")
}

fn preconditions(guard: FrozenGuard<'_>) -> FrozenApplicationPreconditions {
    let contract: CompiledCommitGuard = serde_json::from_value(json!({
        "input": "guard-target",
        "recordType": guard.entity,
        "field": guard.field,
        "revisionUnchanged": false,
        "atLeast": null,
        "atMost": null,
        "currentDate": null
    }))
    .expect("commit guard");
    FrozenApplicationPreconditions {
        contract: vec![contract],
        evidence: Vec::new(),
        input_values: BTreeMap::from([(
            "guard-target".to_owned(),
            Value::String(guard.record.to_string()),
        )]),
        targets: vec![FrozenGuardTargetSnapshot {
            id: "guard-target".to_owned(),
            entity_id: guard.entity.to_owned(),
            record_id: record_id(guard.record),
            expected_revision: 1,
            values: BTreeMap::from([(guard.field.to_owned(), guard.value)]),
        }],
        evidence_timestamp_inputs: None,
    }
}

fn record_id(record: Uuid) -> RecordId {
    RecordId::new(record.to_string()).expect("record id")
}

fn revision(value: i64) -> RecordRevision {
    RecordRevision::new(value).expect("record revision")
}
