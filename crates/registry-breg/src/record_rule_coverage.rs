// SPDX-License-Identifier: Apache-2.0
//! Which Record field rules an Action can break without its served schema
//! saying so.
//!
//! A Record rule becomes a rule of the Action's inputs only when a create
//! fills every field of the rule from an input of its own. The commit checks
//! the other rules all the same, so the author's report lists them. The report
//! also states the whole-number range of a field that an input fills directly.

use std::collections::{BTreeMap, BTreeSet};

use registry_platform_predicate::{evaluate_expr, EvalContext, PredicateExpr};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::contract::{ConstraintSource, Operation};
use crate::diagnostics::Diagnostic;
use crate::model::{
    CompiledAction, CompiledActionInventory, CompiledEntity, CompiledPlanEffect,
    CompiledPlanMutation, CompiledPlanValue,
};

/// Why a Record rule is not a rule of the Action's inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum UncarriedReason {
    /// A script decides what the Action writes.
    ScriptedPlan,
    /// The rule reads a field no input sets: a fixed value, the stored one, or
    /// one a create leaves empty.
    ControllingFieldNotAnInput,
    /// The rule governs a field no input sets.
    GovernedFieldNotAnInput,
    /// An omitted input keeps the value the Record already holds.
    StoredValueKept,
    /// One input fills several fields of the Record.
    InputFillsSeveralFields,
}

/// One Record rule the commit checks and no question carries.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UncarriedRule<'a> {
    id: String,
    record_type: &'a str,
    effect: &'a str,
    field: &'a str,
    kind: &'static str,
    when: &'a PredicateExpr,
    reads: BTreeSet<String>,
    /// The input that sets the governed field, when one does.
    #[serde(skip_serializing_if = "Option::is_none")]
    input: Option<&'a str>,
    reason: UncarriedReason,
}

/// What an effect writes to each field.
struct Writes<'a> {
    operation: Operation,
    values: BTreeMap<&'a str, Option<&'a CompiledPlanValue>>,
}

impl<'a> Writes<'a> {
    fn of(effect: &'a CompiledPlanEffect) -> Self {
        let values = effect
            .mutations
            .iter()
            .map(|mutation| match mutation {
                CompiledPlanMutation::Set { field, value } => (field.as_str(), Some(value)),
                CompiledPlanMutation::Clear { field } => (field.as_str(), None),
            })
            .collect();
        Self {
            operation: effect.operation,
            values,
        }
    }

    /// A scripted effect that writes none of the fields of the rule in question.
    fn nothing(operation: Operation) -> Self {
        Self {
            operation,
            values: BTreeMap::new(),
        }
    }

    fn input(&self, field: &str) -> Option<&'a str> {
        match self.values.get(field) {
            Some(Some(CompiledPlanValue::FromInput { input })) => Some(input),
            _ => None,
        }
    }

    fn empties(&self, field: &str) -> bool {
        matches!(
            self.values.get(field),
            Some(None | Some(CompiledPlanValue::Literal { value: Value::Null }))
        )
    }

    /// Whether this is a create that gives the field no value.
    fn leaves_empty(&self, entity: &CompiledEntity, field: &str) -> bool {
        self.operation == Operation::Create
            && !self.values.contains_key(field)
            && entity
                .fields
                .get(field)
                .is_some_and(|field| field.generate.is_none())
    }

    /// Whether the rule's condition holds, when the effect fixes every field
    /// it reads. `None` when an input, a stored value or the date decides it.
    fn settled(&self, entity: &CompiledEntity, expr: &PredicateExpr) -> Option<bool> {
        if expr.uses_today() {
            return None;
        }
        let mut row = Map::new();
        let mut types = BTreeMap::new();
        for subject in expr.subjects() {
            let field = entity.fields.get(&subject)?;
            let value = match self.values.get(subject.as_str()) {
                Some(None) => Value::Null,
                Some(Some(CompiledPlanValue::Literal { value })) => value.clone(),
                // A create leaves the field empty unless BReg generates it.
                None if self.operation == Operation::Create && field.generate.is_none() => {
                    Value::Null
                }
                _ => return None,
            };
            types.insert(
                subject.clone(),
                crate::predicate::breg_neutral_type(&field.field_type),
            );
            row.insert(subject, value);
        }
        Some(evaluate_expr(expr, &types, &row, &EvalContext::empty()))
    }

    /// Whether the effect always satisfies the rule, whatever is sent.
    fn satisfies(
        &self,
        action: &CompiledAction,
        entity: &CompiledEntity,
        field: &str,
        kind: &str,
        expr: &PredicateExpr,
    ) -> bool {
        let settled = self.settled(entity, expr);
        if kind == "allowed-when" {
            return settled == Some(true)
                || self.empties(field)
                || self.leaves_empty(entity, field);
        }
        let always_filled = match self.values.get(field) {
            Some(Some(CompiledPlanValue::Literal { value })) => !value.is_null(),
            Some(Some(CompiledPlanValue::FromEffect { .. })) => true,
            Some(Some(CompiledPlanValue::FromInput { input })) => action
                .inputs
                .iter()
                .any(|candidate| candidate.id == *input && candidate.required),
            None => {
                self.operation == Operation::Create
                    && entity
                        .fields
                        .get(field)
                        .is_some_and(|field| field.generate.is_some())
            }
            _ => false,
        };
        settled == Some(false) || always_filled
    }

    fn reason(&self, field: &str, reads: &BTreeSet<String>) -> Option<UncarriedReason> {
        if reads.iter().any(|subject| self.input(subject).is_none()) {
            return Some(UncarriedReason::ControllingFieldNotAnInput);
        }
        let Some(governed) = self.input(field) else {
            return Some(UncarriedReason::GovernedFieldNotAnInput);
        };
        if self.operation != Operation::Create {
            return Some(UncarriedReason::StoredValueKept);
        }
        let fills_several = |input: &str| {
            self.values
                .keys()
                .filter(|written| self.input(written) == Some(input))
                .count()
                > 1
        };
        (fills_several(governed)
            || reads
                .iter()
                .filter_map(|subject| self.input(subject))
                .any(fills_several))
        .then_some(UncarriedReason::InputFillsSeveralFields)
    }
}

/// Every Record rule this Action can break that its served schema leaves out.
pub(crate) fn uncarried_rules<'a>(
    action: &'a CompiledAction,
    entities: &'a BTreeMap<String, CompiledEntity>,
) -> Vec<UncarriedRule<'a>> {
    let mut found = Vec::new();
    for write in action.handler.iter().flat_map(|plan| &plan.writes) {
        let ceiling = &write.ceiling;
        if !matches!(ceiling.operation, Operation::Create | Operation::Patch) {
            continue;
        }
        let Some(entity) = entities.get(&ceiling.target_entity_id) else {
            continue;
        };
        for (field, kind, expr) in record_rules(entity) {
            let reads = expr.subjects();
            let touched = ceiling.fields.contains(field) || !reads.is_disjoint(&ceiling.fields);
            if touched
                || ceiling.operation == Operation::Create
                    && !Writes::nothing(ceiling.operation)
                        .satisfies(action, entity, field, kind, expr)
            {
                found.push(UncarriedRule {
                    id: crate::predicate::field_rule_id(field, kind),
                    record_type: &entity.id,
                    effect: &write.id,
                    field,
                    kind,
                    when: expr,
                    reads,
                    input: None,
                    reason: UncarriedReason::ScriptedPlan,
                });
            }
        }
    }
    for effect in &action.effects {
        if !matches!(effect.operation, Operation::Create | Operation::Patch) {
            continue;
        }
        let Some(entity) = entities.get(&effect.target.entity_id) else {
            continue;
        };
        let writes = Writes::of(effect);
        for (field, kind, expr) in record_rules(entity) {
            let reads = expr.subjects();
            // A create decides every field, also the ones it leaves empty.
            let touched = effect.operation == Operation::Create
                || writes.values.contains_key(field)
                || reads
                    .iter()
                    .any(|subject| writes.values.contains_key(subject.as_str()));
            if !touched || writes.satisfies(action, entity, field, kind, expr) {
                continue;
            }
            if let Some(reason) = writes.reason(field, &reads) {
                found.push(UncarriedRule {
                    id: crate::predicate::field_rule_id(field, kind),
                    record_type: &entity.id,
                    effect: &effect.id,
                    field,
                    kind,
                    when: expr,
                    reads,
                    input: writes.input(field),
                    reason,
                });
            }
        }
    }
    found
}

/// The stored whole-number range that a value of one input must meet.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct StoredRange {
    #[serde(skip_serializing_if = "Option::is_none")]
    minimum: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maximum: Option<i64>,
}

/// The range of each input that a create or patch writes unchanged to fields
/// with an `int-range` constraint. An input that fills several fields must
/// meet all their ranges. A script can change a value before it is stored, so
/// a scripted plan states none.
pub(crate) fn stored_ranges<'a>(
    action: &'a CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
) -> BTreeMap<&'a str, StoredRange> {
    let mut ranges: BTreeMap<&str, StoredRange> = BTreeMap::new();
    if action.handler.is_some() {
        return ranges;
    }
    for effect in &action.effects {
        let Some(entity) = entities.get(&effect.target.entity_id) else {
            continue;
        };
        if !matches!(effect.operation, Operation::Create | Operation::Patch) {
            continue;
        }
        for mutation in &effect.mutations {
            let CompiledPlanMutation::Set {
                field: written,
                value:
                    CompiledPlanValue::FromInput { input }
                    | CompiledPlanValue::FromInputOrClear { input },
            } = mutation
            else {
                continue;
            };
            for constraint in entity.constraints.values() {
                let ConstraintSource::IntRange {
                    field,
                    minimum,
                    maximum,
                    ..
                } = constraint
                else {
                    continue;
                };
                if field == written {
                    let range = ranges.entry(input).or_default();
                    range.minimum = range.minimum.max(*minimum);
                    range.maximum = match (range.maximum, *maximum) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                }
            }
        }
    }
    ranges
}

fn record_rules(
    entity: &CompiledEntity,
) -> impl Iterator<Item = (&str, &'static str, &PredicateExpr)> {
    entity.fields.values().flat_map(|field| {
        field
            .field_rules()
            .map(|(kind, expr)| (field.id.as_str(), kind, expr))
    })
}

fn patches(action: &CompiledAction) -> impl Iterator<Item = &CompiledPlanEffect> {
    action
        .effects
        .iter()
        .filter(|effect| effect.operation == Operation::Patch)
}

/// Warn about an Action that can end a field's `allowedWhen` condition and
/// cannot empty the field. Omitting the input keeps the stored value, so the
/// commit refuses the change. An Action that empties the field is the way out,
/// and a project that has one gets no warning.
pub(crate) fn unclearable_field_findings(
    inventory: &CompiledActionInventory,
    entities: &BTreeMap<String, CompiledEntity>,
) -> Vec<Diagnostic> {
    let mut emptied: BTreeSet<(String, String)> = BTreeSet::new();
    for action in &inventory.actions {
        for effect in patches(action) {
            let writes = Writes::of(effect);
            for field in writes.values.keys().filter(|field| writes.empties(field)) {
                emptied.insert((effect.target.entity_id.clone(), (*field).to_owned()));
            }
        }
        for write in action.handler.iter().flat_map(|plan| &plan.writes) {
            if write.ceiling.operation == Operation::Patch {
                for field in &write.ceiling.fields {
                    emptied.insert((write.ceiling.target_entity_id.clone(), field.clone()));
                }
            }
        }
    }
    let mut findings = Vec::new();
    for action in &inventory.actions {
        for effect in patches(action) {
            let Some(entity) = entities.get(&effect.target.entity_id) else {
                continue;
            };
            let writes = Writes::of(effect);
            for (field, kind, expr) in record_rules(entity) {
                let reads = expr.subjects();
                let changes = reads
                    .iter()
                    .filter(|subject| writes.values.contains_key(subject.as_str()))
                    .map(String::as_str)
                    .collect::<Vec<_>>();
                if kind != "allowed-when"
                    || changes.is_empty()
                    || writes.settled(entity, expr) == Some(true)
                    || emptied.contains(&(entity.id.clone(), field.to_owned()))
                {
                    continue;
                }
                findings.push(Diagnostic::finding(
                    "breg.field-rule.governed-field-not-clearable",
                    format!("actions[id={}].plan.effects[id={}]", action.id, effect.id),
                    &format!(
                        "this change can set `{}` so that `{}` must be empty on `{}`, and cannot empty `{}`: leaving its input out keeps the stored value, so BReg refuses the change; add an Action that lists `{}` under `clear`",
                        changes.join("`, `"), field, entity.id, field, field
                    ),
                ));
            }
        }
    }
    findings
}
