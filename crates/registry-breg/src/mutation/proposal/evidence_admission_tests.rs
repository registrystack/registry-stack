// SPDX-License-Identifier: Apache-2.0
//! Apply verifies a submission's frozen commit Evidence rules and commit
//! guards as its compatibility check admitted it.

use serde_json::json;

use super::{
    admit_frozen_rules, admitted_evidence_guards, frozen_evidence_timestamp_inputs, MutationError,
};
use crate::migration_plan::open_work::tests::{
    compile, compiled_action, source, with_commit_evidence, ACTION,
};
use crate::model::{CompiledAction, CompiledCommitEvidence};
use crate::proposal_retention::SubmissionAdmission;
use crate::proposal_workflow::FrozenApplicationPreconditions;

/// The Action as compiled from `value`.
fn action(value: &serde_json::Value) -> CompiledAction {
    compiled_action(&compile(value), ACTION)
        .expect("the Action compiles")
        .clone()
}

/// The predecessor's Action, frozen with its commit Evidence rule, and a
/// candidate whose rule requires the opposite answer.
fn frozen_and_changed() -> (CompiledAction, CompiledAction) {
    let frozen = with_commit_evidence(source());
    let mut changed = frozen.clone();
    changed["actions"][ACTION]["commitGuards"]["evidence"][0]["when"]["equals"] = json!(false);
    (action(&frozen), action(&changed))
}

fn preconditions(evidence: Vec<CompiledCommitEvidence>) -> FrozenApplicationPreconditions {
    FrozenApplicationPreconditions {
        contract: Vec::new(),
        evidence,
        input_values: Default::default(),
        targets: Vec::new(),
        evidence_timestamp_inputs: None,
    }
}

#[test]
fn a_carried_submission_is_verified_against_its_frozen_rule() {
    let (before, after) = frozen_and_changed();
    assert_ne!(before.commit_evidence, after.commit_evidence);
    let frozen = preconditions(before.commit_evidence.clone());
    let guards =
        admitted_evidence_guards(&after, Some(&frozen), Some(SubmissionAdmission::Carried))
            .expect("a carried submission stands on its frozen rule");
    // Only the fingerprint is the active Action's: the acquisition is asked
    // through its contract.
    let mut expected = before.commit_evidence.clone();
    expected[0].capability.contract_fingerprint = after.commit_evidence[0]
        .capability
        .contract_fingerprint
        .clone();
    assert_eq!(guards, expected);
}

/// Evidence signs its current configuration revision alone, so a carried rule
/// is asked under the revision the active Action names, with its own `when`.
#[test]
fn a_carried_submission_is_asked_under_the_active_evidence_revision() {
    let (before, mut after) = frozen_and_changed();
    let revision = format!("sha256:{}", "9".repeat(64));
    let active = &mut after.commit_evidence[0].capability;
    active.definition.configuration_revision = revision.clone();
    active.contract_fingerprint = format!("sha256:{}", "8".repeat(64));
    let fingerprint = active.contract_fingerprint.clone();
    let frozen = preconditions(before.commit_evidence.clone());
    let guards =
        admitted_evidence_guards(&after, Some(&frozen), Some(SubmissionAdmission::Carried))
            .expect("a carried submission stands on its frozen rule");
    assert_eq!(guards[0].when, before.commit_evidence[0].when);
    assert_eq!(
        guards[0].capability.definition.configuration_revision,
        revision
    );
    assert_eq!(guards[0].capability.contract_fingerprint, fingerprint);
}

#[test]
fn a_same_revision_submission_whose_frozen_rule_differs_is_refused() {
    let (before, after) = frozen_and_changed();
    let frozen = preconditions(before.commit_evidence.clone());
    assert_eq!(
        admitted_evidence_guards(
            &after,
            Some(&frozen),
            Some(SubmissionAdmission::SameRevision)
        ),
        Err(MutationError::PreconditionFailed)
    );
    assert_eq!(
        admitted_evidence_guards(
            &before,
            Some(&frozen),
            Some(SubmissionAdmission::SameRevision)
        ),
        Ok(before.commit_evidence.clone())
    );
}

#[test]
fn an_unadmitted_submission_is_refused() {
    let (before, _) = frozen_and_changed();
    let frozen = preconditions(before.commit_evidence.clone());
    assert_eq!(
        admitted_evidence_guards(&before, Some(&frozen), None),
        Err(MutationError::PreconditionFailed)
    );
}

#[test]
fn frozen_commit_guards_must_equal_the_active_ones_only_under_the_same_revision() {
    let mut guarded = source();
    guarded["actions"][ACTION]["commitGuards"]["targets"] =
        json!([{"input":"item","revision":"unchanged"}]);
    let guards = action(&guarded).requires;
    assert_eq!(guards.len(), 1);
    for (frozen, active) in [(&guards[..], &[][..]), (&[][..], &guards[..])] {
        assert_eq!(
            admit_frozen_rules(Some(SubmissionAdmission::SameRevision), frozen, active),
            Err(MutationError::PreconditionFailed)
        );
        assert_eq!(
            admit_frozen_rules(Some(SubmissionAdmission::SameRevision), frozen, frozen),
            Ok(())
        );
        assert_eq!(
            admit_frozen_rules(Some(SubmissionAdmission::Carried), frozen, active),
            Ok(())
        );
        assert_eq!(
            admit_frozen_rules(None, frozen, frozen),
            Err(MutationError::PreconditionFailed)
        );
    }
}

/// A snapshot frozen before Submit recorded its timestamp inputs reads the
/// flag from the active Action, and refuses an input the Action no longer
/// declares.
#[test]
fn a_legacy_snapshot_refuses_an_evidence_input_the_action_no_longer_declares() {
    let (before, _) = frozen_and_changed();
    let mut rule = serde_json::to_value(&before.commit_evidence[0]).unwrap();
    rule["when"] = json!({"output": "active", "equals": {"input": "label"}});
    rule["whenInputIds"] = json!(["label"]);
    let reads_label: CompiledCommitEvidence = serde_json::from_value(rule.clone()).unwrap();
    let frozen = preconditions(vec![reads_label]);
    assert_eq!(
        frozen_evidence_timestamp_inputs(&before, Some(&frozen)),
        Ok(Default::default()),
        "a declared string input is no timestamp"
    );
    let mut undeclared = before.clone();
    undeclared.inputs.retain(|input| input.id != "label");
    assert_eq!(
        frozen_evidence_timestamp_inputs(&undeclared, Some(&frozen)),
        Err(MutationError::PreconditionFailed)
    );
    let mut stated = frozen.clone();
    stated.evidence_timestamp_inputs = Some(Default::default());
    assert_eq!(
        frozen_evidence_timestamp_inputs(&undeclared, Some(&stated)),
        Ok(Default::default()),
        "a snapshot that froze its timestamp inputs reads nothing of the active Action"
    );
}
