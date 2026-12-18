// SPDX-License-Identifier: Apache-2.0
//! Guard-only Evidence binding shared by both commit controllers.

use crate::action_evidence_client::{EvidenceSubjects, VerifiedAcquisition};
use crate::action_evidence_contracts::CompiledEvidenceCapability;
use crate::model::{
    CompiledCommitEvidence, CompiledCommitEvidenceExpected, CompiledCommitEvidenceSelector,
};
use crate::mutation::{EvidenceFailure, MutationError};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The caller supplies only rows admitted and locked by its target authority,
/// keyed by logical reference input. No record values enter the plan evaluator.
pub(crate) fn requests(
    guards: &[CompiledCommitEvidence],
    inputs: &Map<String, Value>,
    records: &BTreeMap<String, Map<String, Value>>,
) -> Result<Vec<(CompiledEvidenceCapability, EvidenceSubjects)>, MutationError> {
    guards
        .iter()
        .map(|guard| {
            let subjects = guard
                .subjects
                .iter()
                .map(|(role, subject)| {
                    let values = subject
                        .selectors
                        .iter()
                        .map(|(name, selector)| {
                            let value = match selector {
                                CompiledCommitEvidenceSelector::Input { input } => {
                                    inputs.get(input)
                                }
                                CompiledCommitEvidenceSelector::TargetField { input, field } => {
                                    records.get(input).and_then(|row| row.get(field))
                                }
                            }
                            .ok_or(MutationError::PreconditionFailed)?;
                            Ok((name.clone(), value.clone()))
                        })
                        .collect::<Result<BTreeMap<_, _>, MutationError>>()?;
                    Ok((role.clone(), values))
                })
                .collect::<Result<EvidenceSubjects, MutationError>>()?;
            crate::action_evidence_validation::validate_call_arguments(
                &guard.capability,
                &subjects,
            )
            .map_err(MutationError::from)?;
            Ok((guard.capability.clone(), subjects))
        })
        .collect()
}

pub(crate) fn target_fields(
    guards: &[CompiledCommitEvidence],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut fields = BTreeMap::<String, BTreeSet<String>>::new();
    for selector in guards
        .iter()
        .flat_map(|guard| guard.subjects.values())
        .flat_map(|subject| subject.selectors.values())
    {
        if let CompiledCommitEvidenceSelector::TargetField { input, field } = selector {
            fields
                .entry(input.clone())
                .or_default()
                .insert(field.clone());
        }
    }
    fields
}

/// The inputs an Evidence requirement compares an output with.
pub(crate) fn requirement_inputs(guards: &[CompiledCommitEvidence]) -> BTreeSet<&str> {
    guards
        .iter()
        .flat_map(|guard| &guard.requires)
        .filter_map(|requirement| match &requirement.expected {
            CompiledCommitEvidenceExpected::FromInput { input } => Some(input.as_str()),
            _ => None,
        })
        .collect()
}

/// The inputs an Evidence requirement reads that `inputs` declares as
/// timestamps. A read input `inputs` does not declare is refused, never
/// taken as "not a timestamp".
pub(crate) fn timestamp_inputs(
    guards: &[CompiledCommitEvidence],
    inputs: &[crate::model::CompiledActionInput],
) -> Result<BTreeSet<String>, MutationError> {
    let mut timestamps = BTreeSet::new();
    for read in requirement_inputs(guards) {
        let declared = inputs
            .iter()
            .find(|input| input.id == read)
            .ok_or(MutationError::PreconditionFailed)?;
        if matches!(
            declared.field_type,
            crate::contract::FieldTypeSource::Timestamp
        ) {
            timestamps.insert(read.to_owned());
        }
    }
    Ok(timestamps)
}

/// Verify identity, current signed validity, observation age, and every frozen
/// predicate. Outputs only admit or refuse the already frozen effects.
pub(crate) fn verify(
    guards: &[CompiledCommitEvidence],
    inputs: &Map<String, Value>,
    is_timestamp: impl Fn(&str) -> bool,
    acquisitions: &[VerifiedAcquisition],
) -> Result<(), MutationError> {
    if acquisitions.len() != guards.len() {
        return Err(MutationError::PreconditionFailed);
    }
    let now = chrono::Utc::now();
    for (guard, acquisition) in guards.iter().zip(acquisitions) {
        if acquisition.capability_id() != guard.capability.id
            || acquisition.contract_fingerprint() != guard.capability.contract_fingerprint
        {
            return Err(MutationError::PreconditionFailed);
        }
        acquisition
            .validate_acceptance(now)
            .map_err(|_| MutationError::stale_evidence(None))?;
        crate::action_evidence_validation::validate_selected_outputs(
            &guard.capability,
            acquisition.outputs(),
        )
        .map_err(MutationError::from)?;
        for requirement in &guard.requires {
            let actual = acquisition.outputs().get(&requirement.output);
            let accepted = match &requirement.expected {
                CompiledCommitEvidenceExpected::Literal { value } => actual == Some(value),
                CompiledCommitEvidenceExpected::FromInput { input } => actual
                    .zip(inputs.get(input))
                    .is_some_and(|(actual, expected)| {
                        crate::commit_guard::predicate_values_equal(
                            actual,
                            expected,
                            is_timestamp(input),
                        )
                    }),
                CompiledCommitEvidenceExpected::AtLeast { value } => actual
                    .and_then(Value::as_i64)
                    .is_some_and(|actual| actual >= *value),
                CompiledCommitEvidenceExpected::AtMost { value } => actual
                    .and_then(Value::as_i64)
                    .is_some_and(|actual| actual <= *value),
            };
            if !accepted {
                return Err(MutationError::ActionEvidenceFailure {
                    capability: None,
                    failure: EvidenceFailure::UnmetPredicate,
                });
            }
        }
    }
    Ok(())
}

/// Whether a frozen guard names a capability that the active guards also
/// name under a different Evidence configuration revision. Evidence signs
/// its current revision, so a request built from such a frozen guard can
/// never be accepted; only a new submission under the active guards can be.
pub(crate) fn configuration_revision_changed(
    frozen: &[CompiledCommitEvidence],
    active: &[CompiledCommitEvidence],
) -> bool {
    frozen.iter().any(|frozen| {
        active.iter().any(|active| {
            active.capability.id == frozen.capability.id
                && active.capability.definition.configuration_revision
                    != frozen.capability.definition.configuration_revision
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(id: &str, revision: char) -> CompiledCommitEvidence {
        serde_json::from_value(serde_json::json!({
            "capability": {
                "id":id, "provider":"provider", "contractFingerprint":"sha256:closed",
                "assuranceProfile":"local", "audience":"urn:example:audience", "issuedBy":"urn:example:issuer", "providedBy":"urn:example:provider",
                "outputs":["status"], "maximumObservationAgeSeconds":60, "subjectResolution":"trusted-provider-exact-selector",
                "definition": {
                    "handle":"status", "requirement":"urn:example:requirement",
                    "configurationRevision":format!("sha256:{}", revision.to_string().repeat(64)),
                    "kind":"criterion", "evidenceType":"urn:example:type", "purpose":"registration",
                    "responseFormats":["signed-jws"], "referenceFrameworks":[],
                    "subjects":[{"role":"subject", "cardinality":"one", "selector":{"profile":"exact", "valueOrigin":"request", "maximumAggregateBytes":64, "fields":[{"type":"string","name":"reference","minimumBytes":1,"maximumBytes":64}]}}],
                    "concepts":[{"handle":"status","concept":"urn:example:concept","required":true,"form":{"type":"boolean"}}]
                }
            },
            "subjects": {},
            "requires": []
        }))
        .unwrap()
    }

    #[test]
    fn a_changed_revision_for_the_same_capability_is_detected() {
        let frozen = [guard("status", '1'), guard("category", '1')];
        assert!(!configuration_revision_changed(&frozen, &frozen));
        assert!(configuration_revision_changed(
            &frozen,
            &[guard("status", '1'), guard("category", '2')]
        ));
        assert!(configuration_revision_changed(
            &[guard("status", '1')],
            &[guard("status", '2')]
        ));
    }

    #[test]
    fn a_capability_only_one_side_names_is_not_a_revision_change() {
        assert!(!configuration_revision_changed(
            &[guard("status", '1')],
            &[guard("category", '2')]
        ));
        assert!(!configuration_revision_changed(
            &[],
            &[guard("status", '2')]
        ));
        assert!(!configuration_revision_changed(
            &[guard("status", '1')],
            &[]
        ));
    }
}
