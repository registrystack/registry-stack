// SPDX-License-Identifier: Apache-2.0
//! Guard-only Evidence binding shared by both commit controllers.

use crate::action_evidence_client::{EvidenceSubjects, VerifiedAcquisition};
use crate::action_evidence_contracts::CompiledEvidenceCapability;
use crate::model::{CompiledCommitEvidence, CompiledCommitEvidenceSelector};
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

/// The inputs an Evidence requirement reads that `inputs` declares as
/// timestamps. A read input `inputs` does not declare is refused, never
/// taken as "not a timestamp".
pub(crate) fn timestamp_inputs(
    guards: &[CompiledCommitEvidence],
    inputs: &[crate::model::CompiledActionInput],
) -> Result<BTreeSet<String>, MutationError> {
    let mut timestamps = BTreeSet::new();
    for read in CompiledCommitEvidence::requirement_inputs(guards) {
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
    _is_timestamp: impl Fn(&str) -> bool,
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
        if let Some(expr) = &guard.when {
            let outputs: Map<String, Value> = acquisition
                .outputs()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let ctx = registry_platform_predicate::EvalContext::with_inputs_and_today(inputs, None);
            if !registry_platform_predicate::evaluate_expr(
                expr,
                &guard.when_output_types,
                &outputs,
                &ctx,
            ) {
                return Err(MutationError::ActionEvidenceFailure {
                    capability: None,
                    failure: EvidenceFailure::UnmetPredicate,
                });
            }
        }
    }
    Ok(())
}

/// The rules a carried submission froze, asked through the Evidence contract
/// the active Action names. A person decided the rule: its selectors, outputs,
/// condition and maximum age stay frozen. The published definition only says
/// how to ask, and Evidence signs its current revision alone, so it follows
/// the active Action. Activation carried the submission only because the
/// active Action names every frozen capability and the two definitions ask
/// the same ([`evidence_terms`]).
pub(crate) fn under_active_contract(
    frozen: &[CompiledCommitEvidence],
    active: &[CompiledCommitEvidence],
) -> Vec<CompiledCommitEvidence> {
    frozen
        .iter()
        .map(|rule| {
            let mut rule = rule.clone();
            if let Some(active) = active
                .iter()
                .find(|active| active.capability.id == rule.capability.id)
            {
                rule.capability.definition = active.capability.definition.clone();
                rule.capability.contract_fingerprint =
                    active.capability.contract_fingerprint.clone();
            }
            rule
        })
        .collect()
}

/// Members of a compiled capability [`evidence_terms`] leaves out: the rule's
/// own choices, which stay frozen, and what its definition derives.
pub(crate) const CAPABILITY_MEMBERS_OUTSIDE_TERMS: [&str; 4] = [
    "contractFingerprint",
    "definition",
    "maximumObservationAgeSeconds",
    "outputs",
];

/// Members of a published definition that change nothing a frozen rule asks
/// or reads. Any member not named here counts, so a new one blocks until
/// someone decides that it may move.
pub(crate) const DEFINITION_MEMBERS_OUTSIDE_TERMS: [&str; 8] = [
    "alternatives",
    "concepts",
    "configurationRevision",
    "display",
    "handle",
    "label",
    "referenceFrameworks",
    "responseFormats",
];

/// What `rules` ask Evidence, by capability identifier: who answers and
/// signs, for which requirement, type, purpose and selectors, and each output
/// by handle. A frozen rule may adopt a definition only when these are equal
/// for the outputs it reads.
pub(crate) fn evidence_terms(rules: &[CompiledCommitEvidence]) -> Value {
    let terms = rules
        .iter()
        .map(|rule| {
            let mut capability =
                serde_json::to_value(&rule.capability).expect("a compiled capability serializes");
            let mut definition = capability["definition"].take();
            let outputs = definition["concepts"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|concept| {
                    let mut concept = concept.clone();
                    let handle = concept["handle"].as_str().unwrap_or_default().to_owned();
                    without(&mut concept, &["label"]);
                    (handle, concept)
                })
                .collect::<Map<_, _>>();
            without(&mut capability, &CAPABILITY_MEMBERS_OUTSIDE_TERMS);
            without(&mut definition, &DEFINITION_MEMBERS_OUTSIDE_TERMS);
            (
                rule.capability.id.clone(),
                serde_json::json!({
                    "capability": capability,
                    "definition": definition,
                    "outputs": outputs,
                }),
            )
        })
        .collect::<Map<_, _>>();
    Value::Object(terms)
}

fn without(value: &mut Value, members: &[&str]) {
    if let Some(object) = value.as_object_mut() {
        for member in members {
            object.remove(*member);
        }
    }
}

/// Whether `after` names a capability of `before` under another Evidence
/// configuration revision.
pub(crate) fn configuration_revision_changed(
    before: &[CompiledCommitEvidence],
    after: &[CompiledCommitEvidence],
) -> bool {
    before.iter().any(|before| {
        after.iter().any(|after| {
            after.capability.id == before.capability.id
                && after.capability.definition.configuration_revision
                    != before.capability.definition.configuration_revision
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
            "subjects": {}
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
    fn a_carried_rule_keeps_its_condition_and_follows_the_active_definition() {
        let mut frozen = guard("status", '1');
        frozen.capability.maximum_observation_age_seconds = 30;
        let mut active = guard("status", '2');
        active.capability.contract_fingerprint = "sha256:next".to_owned();
        let adopted = under_active_contract(
            &[frozen.clone(), guard("category", '1')],
            std::slice::from_ref(&active),
        );
        assert_eq!(
            adopted[0].capability.definition,
            active.capability.definition
        );
        assert_eq!(adopted[0].capability.contract_fingerprint, "sha256:next");
        assert_eq!(adopted[0].capability.maximum_observation_age_seconds, 30);
        assert_eq!(adopted[0].when, frozen.when);
        assert_eq!(adopted[0].subjects, frozen.subjects);
        assert_eq!(
            adopted[1],
            guard("category", '1'),
            "a capability the active Action no longer names stands as frozen"
        );
    }

    #[test]
    fn the_terms_ignore_the_revision_and_words_and_see_everything_else() {
        let base = guard("status", '1');
        let terms = |edit: &dyn Fn(&mut CompiledCommitEvidence)| {
            let mut edited = base.clone();
            edit(&mut edited);
            evidence_terms(&[edited])
        };
        let same = evidence_terms(std::slice::from_ref(&base));
        assert_eq!(same, evidence_terms(&[guard("status", '2')]));
        assert_eq!(
            same,
            terms(&|rule| rule.capability.maximum_observation_age_seconds = 5)
        );
        for changed in [
            terms(&|rule| rule.capability.issued_by = "urn:example:other".to_owned()),
            terms(&|rule| rule.capability.audience = "urn:example:other".to_owned()),
            terms(&|rule| rule.capability.definition.purpose = "other".to_owned()),
            terms(&|rule| {
                rule.capability.definition.subjects[0]
                    .selector
                    .maximum_aggregate_bytes = 1;
            }),
            terms(&|rule| rule.capability.definition.concepts[0].required = false),
            terms(&|rule| {
                rule.capability.definition.concepts[0].handle = "renamed".to_owned();
            }),
        ] {
            assert_ne!(same, changed);
        }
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
